#!perl
use 5.006;
use strict;
use warnings;
use utf8;
use Test::More;
use lib 't/lib';

use Lilith                 ();
use Lilith::AutoEscalate   ();
use Lilith::DBUtil         ();
use Lilith::Schema         ();
use DBIx::Class::Migration ();
use Digest::SHA            ();
use File::Temp             ();
use IPC::Open3             qw( open3 );
use JSON                   qw( decode_json encode_json );
use Mojo::File             qw( path );
use Test::Mojo             ();

# Text that is not ASCII, in to and back out of a real PostgreSQL server. Also
# rows from prior to 4.0.0, the JSON in which has it encoded as UTF-8 twice.
use TestPG ();

binmode( $_, ':utf8' ) foreach ( Test::More->builder->output, Test::More->builder->failure_output );

plan skip_all => 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found'
	unless TestPG->bindir;

my $pg = eval { TestPG->new };
BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

DBIx::Class::Migration->new(
	schema_class => 'Lilith::Schema',
	schema_args  => [ $pg->dsn, $pg->user, $pg->pass ],
)->dbic_dh->install;

my $config = File::Temp->new( SUFFIX => '.toml' );
print $config 'dsn="' . $pg->dsn . '"' . "\n" . 'user="' . $pg->user . '"' . "\n" . 'pass=""' . "\n";
close($config);
$ENV{LILITH_CONFIG}  = $config->filename;
$ENV{MOJO_LOG_LEVEL} = 'fatal';

my $lilith = Lilith->new( dsn => $pg->dsn, user => $pg->user, pass => $pg->pass );
my $dbh    = $pg->dbh;

# Of the two, one fits in Latin-1 and the other does not, which are different
# cases as far as Perl is concerned.
my %text = ( 'latin' => 'josé', 'wide' => '日本 é' );

# A Baphomet record judging the given user, as the line of its EVE file.
sub eve_line {
	my ($user) = @_;
	return encode_json(
		{
			event_type   => 'banish',
			timestamp    => '2026-01-02T03:04:05Z',
			hostname     => 'gate1',
			msg          => 'login by ' . $user,
			user         => $user,
			subject_vars => { USER => $user },
		}
	);
} ## end sub eve_line

# What PostgreSQL itself says the user in raw of a row is.
sub user_in_raw {
	my ($id) = @_;
	return ( $dbh->selectrow_array( q{select raw->'subject_vars'->>'USER' from baphomet_alerts where id = ?;},
			undef, $id ) )[0];
}

# Everything that decodes raw, against the row with the given ID.
sub check_readers {
	my ( $id, $user, $name ) = @_;

	my $row = $lilith->search( table => 'baphomet', id => [$id], no_time => 1 )->[0];
	is( Lilith::Escalate->decode_event_raw($row)->{raw}{user}, $user, $name . ': escalations' );

	my $rule = Lilith::AutoEscalate->compile( { match => { field => 'raw.user', op => '==', value => $user } } );
	ok( $rule->($row), $name . ': auto escalation rules' );

	my $web = Test::Mojo->new('Lilith::Web');
	$web->get_ok( '/event/baphomet/' . $id )
		->text_like( 'pre.raw-json', qr/"user" : "\Q$user\E"/, $name . ': the event page' );

	my ( $out, $err ) = run_cli( 'event', '-t', 'baphomet', '--id', $id );
	is( decode_json($out)->{raw}{user}, $user, $name . ': lilith event' );
	is( $err,                           '',    '... with no complaint' );
	return;
} ## end sub check_readers

# Runs the lilith command, returning the bytes it printed to STDOUT and STDERR.
# Always with the config of the throwaway server, as it would otherwise use the
# one of the system the test is run on.
sub run_cli {
	my (@args) = @_;
	utf8::encode($_) foreach (@args);
	my $err_file = File::Temp->new;
	my $pid      = open3( my $in, my $out, '>&' . fileno($err_file), $^X, '-Ilib', 'src_bin/lilith',
		'--config', $config->filename, @args );
	my $printed  = join( '', <$out> );
	waitpid( $pid, 0 );
	return ( $printed, path( $err_file->filename )->slurp );
} ## end sub run_cli

subtest 'decode_json_text' => sub {
	for my $kind ( sort keys %text ) {
		my $right = JSON->new->encode( { user => $text{$kind} } );
		my $bytes = encode_json( { user => $text{$kind} } );
		utf8::upgrade( my $twice = $bytes );
		is( Lilith::DBUtil::decode_json_text($right)->{user}, $text{$kind}, $kind . ' stored right' );
		is( Lilith::DBUtil::decode_json_text($bytes)->{user}, $text{$kind}, $kind . ' as bytes' );
		is( Lilith::DBUtil::decode_json_text($twice)->{user}, $text{$kind}, $kind . ' encoded twice' );
	}
	is( Lilith::DBUtil::decode_json_text(undef),    undef, 'undef' );
	is( Lilith::DBUtil::decode_json_text('{ nope'), undef, 'not JSON' );
}; ## end 'decode_json_text' => sub

for my $kind ( sort keys %text ) {
	my $user = $text{$kind};

	subtest 'followed from a file, ' . $kind => sub {
		my $line = eve_line($user);
		my $row  = $lilith->parse_eve(
			type     => 'baphomet',
			json     => decode_json($line),
			instance => 'foo-pie',
			raw      => $line
		);
		my $id = $lilith->insert_alert( type => 'baphomet', row => $row );
		is( user_in_raw($id), $user, 'stored right in raw' );
		is( ( $dbh->selectrow_array( 'select username from baphomet_alerts where id = ?;', undef, $id ) )[0],
			$user, 'and in a column' );
		check_readers( $id, $user, 'readers' );
	}; ## end sub

	subtest 'pushed to the receiver, ' . $kind => sub {
		my $line = eve_line($user);
		my $row  = $lilith->parse_eve(
			type     => 'baphomet',
			json     => decode_json($line),
			instance => 'foo-pie',
			raw      => $line
		);
		my $key      = $lilith->receiver_apikey_create( name => $kind )->{apikey};
		my $receiver = Test::Mojo->new('Lilith::Receiver');

		# as a string of UTF-8 bytes is what Lilu sends
		my %raw_as = ( 'a object' => decode_json($line), 'text' => JSON->new->encode( decode_json($line) ), 'bytes' => $line );
		for my $form ( sort keys %raw_as ) {
			$receiver->post_ok(
				'/eve/baphomet_alerts' => { Authorization => 'Bearer ' . $key },
				json                   => { %{$row}, raw => $raw_as{$form} }
			)->status_is(201);
			is( user_in_raw( $receiver->tx->res->json->{id} ), $user, 'raw sent as ' . $form . ' stored right' );
		}
	}; ## end sub

	subtest 'a row from before, ' . $kind => sub {
		utf8::upgrade( my $twice = eve_line($user) );
		my ($id) = $dbh->selectrow_array(
			q{insert into baphomet_alerts ( instance, host, timestamp, event_id, event_type, raw )}
				. q{ values ( 'foo-pie', 'gate1', '2026-01-02', 'e', 'banish', ?::jsonb ) returning id;},
			undef, $twice
		);
		isnt( user_in_raw($id), $user, 'is not stored right' );
		check_readers( $id, $user, 'readers' );
	}; ## end sub
} ## end for my $kind ( sort keys %text )

subtest 'event_id with no address' => sub {
	my %ids;
	for my $user ( 'jose', values(%text) ) {
		my $row = $lilith->parse_eve( type => 'baphomet', json => decode_json( eve_line($user) ) );
		$ids{ $row->{event_id} } = 1;
	}
	is( scalar( keys(%ids) ), 3, 'one apiece' );

	# what Lilu comes up with for this has to match
	is(
		$lilith->parse_eve( type => 'baphomet', json => decode_json( eve_line( $text{latin} ) ) )->{event_id},
		Digest::SHA::sha256_base64( 'gate1' . '2026-01-02T03:04:05Z' . 'banish' . "USER=jos\xe9" ),
		'unchanged for what already worked'
	);
}; ## end 'event_id with no address' => sub

subtest 'searching' => sub {
	my $user = $text{wide};
	my $web  = Test::Mojo->new('Lilith::Web');
	my %when = ( start => '2026-01-01 00:00:00', end => '2026-01-03 00:00:00' );

	# four of the latest form and the one from before, which bucket apart
	is( scalar( @{ $lilith->search( table => 'baphomet', subjects => 'USER=' . $user, %when ) } ), 4, 'by subject' );
	my ($out) = run_cli( 'search', '-t', 'baphomet', '--user', $user, '-m', 5256000, '--output', 'json' );
	is( scalar( @{ decode_json($out) } ), 4, 'by a argument of the command' );

	# the count of each bucket links to what it stands for, the old one as well
	my $page = $web->get_ok( '/search' => form => { table => 'baphomet', bucket => 1, search => 1, %when } )->tx->res->dom;
	unlike( $page->all_text, qr/\x{c3}/, 'nothing garbled on the results page' );
	my @counts;
	for my $link ( $page->find('a[href*="subjects="]')->map( attr => 'href' )->uniq->each ) {
		next unless $link =~ /bucket/ || $link =~ /subjects=USER/;
		my $url = Mojo::URL->new($link);
		my $key = $url->query->param('subjects');
		push( @counts, scalar( @{ $lilith->search( table => 'baphomet', subjects => $key, %when ) } ) );
	}
	is_deeply( [ sort { $a <=> $b } @counts ], [ 1, 1, 4, 4 ], 'the links of the buckets find what is in them' );
}; ## end 'searching' => sub

subtest 'other JSON columns' => sub {
	my $user = $text{wide};

	my $target_id = $lilith->escalation_target_create( name => $user, type => 'Webhook',
		config => { url => 'http://127.0.0.1:1/' . $user } );
	is( ( $dbh->selectrow_array(q{select config->>'url' from escalation_targets;}) )[0],
		'http://127.0.0.1:1/' . $user, 'a target is stored right' );
	is( $lilith->escalation_target_get($target_id)->{config}{url}, 'http://127.0.0.1:1/' . $user, 'and read right' );

	my ( undef, $err ) = run_cli(
		'ae_create', '--name', $user, '--rule',
		JSON->new->encode(
			{ match => { field => 'username', op => '==', value => $user }, actions => [ { escalate_to => [$user] } ] }
		)
	);
	is( $err, '', 'a rule given as a argument' );
	my $rule = $lilith->auto_escalations->[0];
	is( $rule->{name},               $user, 'has its name right' );
	is( $rule->{rule}{match}{value}, $user, 'and what it matches' );
	my ($out) = run_cli('ae_list');
	utf8::decode($out);
	like( $out, qr/\Q$user\E/, 'and is listed right' );

	$lilith->dashboard_save( name => 'default', layout => [ { label => $user } ] );
	is( ( $dbh->selectrow_array(q{select layout->0->>'label' from dashboards;}) )[0], $user, 'a dashboard stored right' );
	is( $lilith->dashboard_get->{layout}[0]{label}, $user, 'and read right' );
}; ## end 'other JSON columns' => sub

$lilith->_escalation_dbh->disconnect;
$dbh->disconnect;
$pg->stop;

done_testing();
