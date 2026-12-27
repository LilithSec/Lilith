#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith                 ();
use Lilith::Schema         ();
use DBIx::Class::Migration ();
use JSON                   qw( decode_json encode_json );

# Lilith->insert_alert with values the columns can not hold, against a real
# PostgreSQL server: TestPG initdb's a throwaway cluster.
use TestPG ();

plan skip_all => 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found'
	unless TestPG->bindir;

my $pg = eval { TestPG->new };
BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

DBIx::Class::Migration->new(
	schema_class => 'Lilith::Schema',
	schema_args  => [ $pg->dsn, $pg->user, $pg->pass ],
)->dbic_dh->install;

my $lilith = Lilith->new( dsn => $pg->dsn, user => $pg->user, pass => $pg->pass );
my $dbh    = $pg->dbh;

# Parse and insert a EVE record as the ingest daemon does, returning the row
# as stored.
sub store {
	my ( $type, $record ) = @_;

	my $line = encode_json($record);
	my $row  = $lilith->parse_eve(
		type     => $type,
		json     => decode_json($line),
		instance => 'foo-pie',
		host     => 'sensor1',
		raw      => $line,
	);
	my $id = eval { $lilith->insert_alert( type => $type, row => $row ) };
	is( $@, '', $type . ' alert stored' );
	return $dbh->selectrow_hashref( 'select * from ' . $type . '_alerts where id = ?;', undef, $id );
} ## end sub store

my %suricata = (
	event_type => 'alert',
	timestamp  => '2026-01-02T03:04:05.000000+0000',
	src_ip     => '192.0.2.1',
	alert      => { signature_id => 5, signature => 'test', gid => 1, rev => 1 },
);

subtest 'NULs' => sub {
	my $stored = store(
		'suricata',
		{
			%suricata,
			alert => { %{ $suricata{alert} }, signature => "te\0st" },
			http  => { url => "/a\0\0b", http_user_agent => 'c:\\u0000', hostname => "\\\0d" },
		}
	);
	is( $stored->{signature}, 'test', 'removed from a column' );
	my $http = decode_json( $stored->{raw} )->{http};
	is( $http->{url},             '/ab',       'removed from raw' );
	is( $http->{http_user_agent}, 'c:\\u0000', 'a literal backslash and u0000 left alone' );
	is( $http->{hostname},        '\\d',       'removed after a literal backslash' );
}; ## end 'NULs' => sub

subtest 'integers' => sub {
	my $stored = store(
		'suricata',
		{
			%suricata,
			src_port => 3221225472,
			flow_id  => '99999999999999999999',
			alert    => { %{ $suricata{alert} }, gid => 4294967295 },
			flow     => { bytes_toclient => 3221225472, bytes_toserver => 2147483647, pkts_toclient => 12 },
		}
	);
	is( $stored->{flow_bytes_toclient}, 3221225472, 'a flow past 2 GiB is kept' );
	is( $stored->{gid},                 4294967295, 'as is the largest gid Suricata has' );
	is( $stored->{flow_pkts_toclient},  12,         'and a ordinary value' );
	is( $stored->{src_port},            undef,      'out of range for a integer is NULL' );
	is( $stored->{flow_id},             undef,      'as is out of range for a bigint' );
	is( decode_json( $stored->{raw} )->{src_port}, 3221225472, 'raw has the real value' );

	# two that each fit in 32 bits, but not once added together
	store( 'suricata', { %suricata, flow => { bytes_toclient => 2000000000, bytes_toserver => 2000000000 } } );
	my $total = $lilith->stats->top( table => 'suricata', column => 'instance', measure => 'bytes',
		start => '2026-01-01', end => '2026-01-03' );
	is( $total->[0]{count}, 3221225472 + 2147483647 + 4000000000, 'the dashboard can total them' );
}; ## end 'integers' => sub

subtest 'text' => sub {
	my $url    = '/' . ( "\x{65e5}" x 300 );
	my $stored = store(
		'cape',
		{
			event_type => 'alert',
			malscore   => 1.5,
			row        => { id => 1, target => '/tmp/foo.exe' },
			http       => { url => $url, hostname => 'foo.example.com' },
			fileinfo   => { size => 3221225472 },
		}
	);
	is( $stored->{url},          substr( $url, 0, 255 ), 'cut to the size of the column, by character' );
	is( $stored->{url_hostname}, 'foo.example.com',      'one that fits is kept' );
	is( $stored->{malscore},     1.5,                    'as is a number' );
	is( $stored->{size},         3221225472,             'and a size past 2 GiB' );
}; ## end 'text' => sub

subtest 'addresses' => sub {
	my %sagan = (
		event_type => 'alert',
		timestamp  => '2026-01-02T03:04:05.000000+0000',
		host       => 'web1',
		src_ip     => '192.0.2.1',
		alert      => { signature_id => 5, signature => 'test', gid => 1, rev => 1 },
	);
	my %stored_as = (
		'198.51.100.7'              => '198.51.100.7',
		'2001:db8::7'               => '2001:db8::7',
		'198.51.100.0/24'           => '198.51.100.0/24',
		'010.001.000.007'           => '10.1.0.7',
		'0.0.0.0'                   => '0.0.0.0',
		'198.51.100.7, 203.0.113.9' => undef,
		'198.51.100.7:8080'         => undef,
		'unknown'                   => undef,
		''                          => undef,
		'256.1.1.1'                 => undef,
	);
	for my $xff ( sort keys %stored_as ) {
		my $stored = store( 'sagan', { %sagan, xff => $xff } );
		is( $stored->{xff},                         $stored_as{$xff}, 'xff "' . $xff . '"' );
		is( $stored->{src_ip},                      '192.0.2.1',      '... with the rest of it as it was' );
		is( decode_json( $stored->{raw} )->{xff}, $xff,             '... and raw has it as it came' );
	}

	is( store( 'suricata', { %suricata, dest_ip => 'nope' } )->{dest_ip}, undef, 'and the same for dest_ip' );
}; ## end 'addresses' => sub

eval { $lilith->insert_alert( type => 'suricata', row => { instance => 'foo-pie' } ) };
like( $@, qr/null value/, 'still dies on one that can not be stored' );

$lilith->_escalation_dbh->disconnect;
$dbh->disconnect;
$pg->stop;

done_testing();
