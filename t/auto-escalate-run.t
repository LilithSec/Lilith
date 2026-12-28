#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith                              ();
use Lilith::Schema                      ();
use Lilith::CLI                         ();
use Lilith::CLI::Command::AutoEscalate  ();
use DBIx::Class::Migration              ();

# Lilith->auto_escalate against a real PostgreSQL server: when alerts are marked
# as handled, and only one run going at a time.
use TestPG ();

Lilith::CLI->set_env_defaults;

plan skip_all => 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found'
	unless TestPG->bindir;

# An escalation type that hands each send to whatever the test has set, with the
# sid of the alert and the name of the target.
my $on_send;

# the note each target was last sent, by its name
my %note_sent;
{
	package TestAutoRun::Hook;
	$INC{'TestAutoRun/Hook.pm'} = __FILE__;
	sub check_config { return 1; }
	sub escalate {
		my ( $class, %args ) = @_;
		$note_sent{ $args{target_name} } = $args{note};
		$on_send->( $args{event}{sid}, $args{target_name} );
		return {};
	}
}

my $pg = eval { TestPG->new };
BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

DBIx::Class::Migration->new(
	schema_class => 'Lilith::Schema',
	schema_args  => [ $pg->dsn, $pg->user, $pg->pass ],
)->dbic_dh->install;

my $lilith = Lilith->new(
	dsn                        => $pg->dsn,
	user                       => $pg->user,
	pass                       => $pg->pass,
	escalation_type_namespaces => ['TestAutoRun'],
);

# a connection of its own, so that it sees what another run would
my $dbh = $pg->dbh;

$lilith->escalation_target_create( name => $_, type => 'Hook', config => {} ) for qw( first second );
for my $target (qw( first second )) {
	$lilith->auto_escalation_create(
		name => 'to ' . $target,
		rule => {
			match   => { field       => 'sid', op => '<', value => 100 },
			actions => [ { escalate_to => [$target] } ],
		},
	);
}

# Clears out the alerts and adds one for each sid. Below 100 both rules match.
sub fresh_alerts {
	my (@sids) = @_;
	$dbh->do('delete from suricata_alerts;');
	for my $sid (@sids) {
		$dbh->do(
			q{insert into suricata_alerts ( instance, host, timestamp, event_id, sid )}
				. q{ values ( 'foo-pie', 'sensor1', now(), 'e', ? );},
			undef, $sid
		);
	}
	return;
} ## end sub fresh_alerts

# The sids of the alerts marked as handled, as a string.
sub marked {
	return join(
		' ',
		@{
			$dbh->selectcol_arrayref(
				'select sid from suricata_alerts where auto_escalated is not null order by sid;')
		}
	);
} ## end sub marked

my @sent;

subtest 'marked when handled' => sub {
	fresh_alerts( 1, 2, 100 );
	@sent = ();
	my @marked_at_send;
	$on_send = sub { push( @sent, join( ':', @_ ) ); push( @marked_at_send, marked() ); };

	my $summaries = $lilith->auto_escalate( tables => ['suricata'] );
	is_deeply( \@sent, [qw( 1:first 1:second 2:first 2:second )], 'each sent the once' );
	is_deeply(
		\@marked_at_send,
		[ '100', '100', '1 100', '1 100' ],
		'unmatched marked first, the rest after the last of their sends'
	);
	is( marked(), '1 2 100', 'all marked in the end' );
	is( $summaries->[0]{scanned}, 3, 'all counted as scanned' );
	is( $summaries->[0]{matched}, 4, 'and each match counted' );

	@sent = ();
	$lilith->auto_escalate( tables => ['suricata'] );
	is_deeply( \@sent, [], 'nothing sent by the next run' );
}; ## end 'marked when handled' => sub

subtest 'a failed send' => sub {
	fresh_alerts(1);
	@sent    = ();
	$on_send = sub { push( @sent, join( ':', @_ ) ); die( 'refused' . "\n" ); };
	$lilith->auto_escalate( tables => ['suricata'] );
	is( marked(), '1', 'still counts as handled' );
};

subtest 'a run that dies' => sub {
	fresh_alerts( 1, 2 );
	@sent    = ();
	$on_send = sub { push( @sent, join( ':', @_ ) ); };
	{
		no warnings 'redefine';
		my $real_auto_mark = \&Lilith::_auto_mark;
		local *Lilith::_auto_mark = sub {
			my ( $self, $events, @rest ) = @_;
			die( 'died here' . "\n" ) if grep { $_->{sid} == 2 } @{$events};
			return $real_auto_mark->( $self, $events, @rest );
		};
		eval { $lilith->auto_escalate( tables => ['suricata'] ); };
		is( $@, "died here\n", 'the error comes through' );
	}
	is( marked(), '1', 'what it finished is marked' );

	@sent = ();
	ok( defined( $lilith->auto_escalate( tables => ['suricata'] ) ), 'the lock was let go of' );
	is_deeply( \@sent, [qw( 2:first 2:second )], 'only the one it died on is sent again' );
}; ## end 'a run that dies' => sub

subtest 'one at a time' => sub {
	fresh_alerts(1);
	@sent = ();

	# A second run started from within a send of the first, in a child so that it
	# has a connection, and so a claim to the lock, of its own.
	my %second;
	$on_send = sub {
		push( @sent, join( ':', @_ ) );
		return if %second;
		for my $dry_run ( 0, 1 ) {
			pipe( my $from_child, my $to_parent ) or die($!);
			my $child = fork() // die($!);
			if ( !$child ) {
				my $summaries = $lilith->auto_escalate( tables => ['suricata'], dry_run => $dry_run );
				syswrite( $to_parent, defined($summaries) ? 'matched ' . $summaries->[0]{matched} : 'refused' );
				require POSIX;
				POSIX::_exit(0);
			}
			close($to_parent);
			$second{$dry_run} = readline($from_child);
			waitpid( $child, 0 );
		} ## end for my $dry_run ( 0, 1 )
	};
	$lilith->auto_escalate( tables => ['suricata'] );
	is( $second{0}, 'refused',   'a second run is refused' );
	is( $second{1}, 'matched 2', 'a dry run is not' );
	is_deeply( \@sent, [qw( 1:first 1:second )], 'nothing sent twice' );
}; ## end 'one at a time' => sub

subtest 'the notes of actions' => sub {
	my $id = $lilith->auto_escalation_create(
		name => 'noted',
		rule => {
			match   => { field => 'sid', op => '==', value => 200 },
			actions => [
				{ escalate_to => [ 'first', 'nobody' ], note => 'for first' },
				{ escalate_to => [ 'second', 'first' ], note => 'for second' },
				{ escalate_to => ['first'],             note => 'never sent' },
			],
		},
	);
	my $run = sub {
		fresh_alerts(200);
		@sent      = ();
		%note_sent = ();
		$on_send   = sub { push( @sent, join( ':', @_ ) ); };
		return $lilith->auto_escalate( tables => ['suricata'], @_ )->[0]{escalations}[0];
	};

	my $entry = $run->();
	is_deeply( \@sent, [qw( 200:first 200:second )], 'each target sent to once' );
	is_deeply( \%note_sent, { first => 'for first', second => 'for second' }, 'with the note of its action' );
	is( $entry->{status}, 'escalated', 'one entry for the match' );
	is_deeply( [ map { $_->{target_name} } @{ $entry->{results} } ], [qw( first second )], 'with all the results' );
	is( scalar( @{ $entry->{target_ids} } ), 2, 'and all the targets' );
	is_deeply( $entry->{unknown_targets}, ['nobody'], 'and those not found' );
	is( $lilith->auto_escalation_get($id)->{match_count}, 1, 'counted as one match' );

	is( scalar( @{ $run->( dry_run => 1 )->{target_ids} } ), 2, 'a dry run gives the same targets' );
	is_deeply( \@sent, [], 'and sends nothing' );

	$lilith->auto_escalation_update(
		id   => $id,
		rule => {
			match   => { field => 'sid', op => '==', value => 200 },
			actions => [ { escalate_to => ['first'], note => '' }, { escalate_to => ['second'], note => 'for second' } ],
		},
	);
	$run->();
	is_deeply(
		\%note_sent,
		{ first => 'auto escalation rule "noted"', second => 'for second' },
		'one with no note names the rule'
	);
	$lilith->auto_escalation_delete($id);
}; ## end 'the notes of actions' => sub

subtest 'the command' => sub {
	fresh_alerts(1);
	@sent    = ();
	$on_send = sub { push( @sent, join( ':', @_ ) ); };
	no warnings qw( redefine once );
	local *Lilith::CLI::Command::lilith = sub { return $lilith; };
	my $run_cmd = sub {
		my ( $out, $err ) = ( '', '' );
		open( my $out_handle, '>', \$out ) or die($!);
		my $old_handle = select($out_handle);
		{
			local *STDERR;
			open( STDERR, '>', \$err ) or die($!);
			bless( {}, 'Lilith::CLI::Command::AutoEscalate' )->execute( { m => 5, by => 'auto', output => 'json' }, [] );
		}
		select($old_handle);
		return ( $out, $err );
	};

	my $holds_lock = $pg->dbh;
	$holds_lock->do('select pg_advisory_lock(5150666);');
	my ( $out, $err ) = $run_cmd->();
	is( $out, "[]\n", 'empty output with another run going' );
	like( $err, qr/another auto_escalate run is still going/, 'and says why' );
	is_deeply( \@sent, [], 'nothing sent' );
	$holds_lock->disconnect;

	( $out, $err ) = $run_cmd->();
	is( $err, '', 'no complaint once that one is gone' );
	is( scalar( @{ JSON::decode_json($out) } ), 4, 'all four tables done by default' );
	is_deeply( \@sent, [qw( 1:first 1:second )], 'and sent' );
}; ## end 'the command' => sub

$lilith->_escalation_dbh->disconnect;
$dbh->disconnect;
$pg->stop;

done_testing();
