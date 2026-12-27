#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith                            ();
use Lilith::CLI                       ();
use Lilith::CLI::Command::CvedbCache  ();
use Lilith::CLI::Command::ShodanCache ();
use Lilith::Schema                    ();
use DBIx::Class::Migration            ();
use JSON                              qw( decode_json );

# Only one run of each of the commands run from a timer going at a time, against
# a real PostgreSQL server. Nothing is asked of Shodan or CVEDB.
use TestPG ();

Lilith::CLI->set_env_defaults;

plan skip_all => 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found'
	unless TestPG->bindir;

my $pg = eval { TestPG->new };
BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

DBIx::Class::Migration->new(
	schema_class => 'Lilith::Schema',
	schema_args  => [ $pg->dsn, $pg->user, $pg->pass ],
)->dbic_dh->install;

my $lilith = Lilith->new( dsn => $pg->dsn, user => $pg->user, pass => $pg->pass );

# Another process, as far as PostgreSQL can tell: a connection of its own.
sub in_another_process {
	my ($code) = @_;
	pipe( my $from_child, my $to_parent ) or die($!);
	my $child = fork();
	die($!) unless defined($child);
	if ( !$child ) {
		syswrite( $to_parent, $code->() );
		require POSIX;
		POSIX::_exit(0);
	}
	close($to_parent);
	my $answer = readline($from_child);
	waitpid( $child, 0 );
	return $answer;
} ## end sub in_another_process

subtest 'the lock' => sub {
	my $other_gets = sub {
		my ($job) = @_;
		return in_another_process( sub { return $lilith->job_lock($job); } );
	};
	is( $lilith->job_lock('shodan_cache'),  1, 'claimed' );
	is( $other_gets->('shodan_cache'),      0, 'and so not to be had by another' );
	is( $other_gets->('cvedb_cache'),       1, 'who can have a different one' );
	is( $lilith->job_lock('cvedb_cache'),   1, 'which goes away with the process that had it' );
	$lilith->job_unlock($_) foreach ( 'shodan_cache', 'cvedb_cache' );
	is( $other_gets->('shodan_cache'), 1, 'to be had once let go of' );

	eval { $lilith->job_lock('nope'); };
	like( $@, qr/"nope" is not a known job/, 'dies on one it does not know' );
}; ## end 'the lock' => sub

my @asked;
my $on_ask = sub { };
{
	no warnings qw( redefine once );
	*Lilith::CLI::Command::config = sub { return {}; };
	*Lilith::CLI::Command::lilith = sub { return $lilith; };
	*Lilith::Shodan::gather       = sub {
		push( @asked, $_[0] );
		$on_ask->();
		return ( { ports => [], vulns => [ { cve => 'CVE-2021-44228' } ], tags => [] }, '', { ip => $_[0] } );
	};
	*Lilith::CVEDB::gather = sub {
		push( @asked, $_[0] );
		$on_ask->();
		return ( { cvss => 10 }, '', { cve => $_[0] } );
	};
}

# Runs one of the commands, returning what it printed to STDOUT and STDERR.
sub run_cmd {
	my ( $command, %opt ) = @_;
	my ( $out, $err ) = ( '', '' );
	open( my $out_handle, '>', \$out ) or die($!);
	my $old_handle = select($out_handle);
	{
		local *STDERR;
		open( STDERR, '>', \$err ) or die($!);
		bless( {}, 'Lilith::CLI::Command::' . $command )
			->execute( { s => 0, limit => 0, output => 'json', %opt }, [] );
	}
	select($old_handle);
	return ( decode_json($out), $err );
} ## end sub run_cmd

$lilith->_escalation_dbh->do( q{insert into suricata_alerts ( instance, host, timestamp, event_id, src_ip )}
		. q{ values ( 'foo-pie', 'sensor1', now(), 'e', '45.0.0.1' );} );

for my $case ( [ 'ShodanCache', 'shodan_cache', '45.0.0.1' ], [ 'CvedbCache', 'cvedb_cache', 'CVE-2021-44228' ] ) {
	my ( $command, $job, $asked_for ) = @{$case};

	subtest $job => sub {
		# a second run from with in a lookup of the first
		my %second;
		@asked  = ();
		$on_ask = sub {
			for my $dry_run ( 0, 1 ) {
				$second{$dry_run} = in_another_process(
					sub {
						my ( $printed, $err ) = run_cmd( $command, dry_run => $dry_run );
						return JSON::encode_json( [ $printed->{summary}, $err ] );
					}
				);
			}
		}; ## end $on_ask = sub
		my ( $printed, $err ) = run_cmd($command);
		is_deeply( \@asked, [$asked_for], 'the first looks up what there is' );
		is( $printed->{summary}{looked_up}, 1,  'and says so' );
		is( $err,                           '', 'with no complaint' );

		my ( $summary, $second_err ) = @{ decode_json( $second{0} ) };
		is_deeply( $summary, { already_running => 1 }, 'the second does nothing' );
		like( $second_err, qr/another $job run is still going/, 'and says why' );
		is( decode_json( $second{1} )->[0]{would_look_up}, 1, 'a dry run does not mind' );

		$on_ask = sub { };
		is( in_another_process( sub { return $lilith->job_lock($job); } ), 1, 'the lock is let go of after' );
	}; ## end sub
} ## end for my $case ( [ 'ShodanCache', 'shodan_cache'...])

subtest 'one address by hand' => sub {
	my $holder = $pg->dbh;
	$holder->do('select pg_advisory_lock(5150667);');
	@asked = ();
	my ( $printed, $err ) = run_cmd( 'ShodanCache', ip => '45.0.0.9' );
	is_deeply( \@asked, ['45.0.0.9'], 'is looked up with another run going' );
	is( $err, '', 'with no complaint' );
	$holder->disconnect;
}; ## end 'one address by hand' => sub

$lilith->_escalation_dbh->disconnect;
$pg->stop;

done_testing();
