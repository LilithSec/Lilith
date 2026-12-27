#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith                 ();
use Lilith::Schema         ();
use DBIx::Class::Migration ();

# Array refs are handed to DBD::Pg as they are. This checks that what goes into the
# array columns comes back out the same, and that the queries taking a list find what
# they should, against a real PostgreSQL server.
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
my $dbh    = $lilith->_escalation_dbh;

# What could be mistaken for part of the array itself, and text both with and
# without Perl's UTF-8 flag.
my @awkward = (
	'plain',     'with space',  ' ',    'a,b',   '{braces}', 'say "hi"',
	q{it's},     'back\\slash', 'NULL', 'what?', '$1',       "two\nlines",
	"caf\x{e9}", "\x{263a}"
);

subtest 'the lists of a shodan_cache row' => sub {
	my %info = (
		ports             => [ 22, 443 ],
		tags              => \@awkward,
		cpes              => ['cpe:/a:nginx:nginx'],
		vulns             => [ { cve => 'CVE-2021-44228', cvss => 9.8 }, { cve => 'CVE-2014-0160' }, 'derp' ],
		hostnames         => [],
		callouts          => [ { key => 'exposed' }, { key => '' } ],
		html_hashes       => [ -12345678901,         5 ],
		cert_fingerprints => ['ab:cd'],
		banner_hashes     => [7],
		products          => ['nginx'],
		port_products     => ['443 nginx 1.18.0'],
	);
	my %stored = (
		%info,
		vulns    => [ 'CVE-2021-44228', 'CVE-2014-0160' ],
		callouts => ['exposed'],
	);

	$lilith->shodan_cache_put( ip => '192.0.2.1', source => 'api', raw => { ports => [22] }, info => \%info );
	my $row = $dbh->selectrow_hashref(q{select * from shodan_cache where ip = '192.0.2.1';});
	foreach my $column ( sort( keys(%stored) ) ) {
		is_deeply( $row->{$column}, $stored{$column}, $column );
	}

	$lilith->shodan_cache_put( ip => '192.0.2.2', source => 'api', raw => {}, info => {} );
	$row = $dbh->selectrow_hashref(q{select * from shodan_cache where ip = '192.0.2.2';});
	foreach my $column ( sort( keys(%stored) ) ) {
		is_deeply( $row->{$column}, [], $column . ' is empty with nothing for it' );
	}

	is_deeply(
		[
			sort( keys(
					%{
						$lilith->shodan_cache_badges(
							ips    => [ '192.0.2.1', '192.0.2.9' ],
							source => 'api',
							ttl    => 3600
						)
					}
			) )
		],
		['192.0.2.1'],
		'looked up by a list of addresses'
	);
}; ## end 'the lists of a shodan_cache row' => sub

subtest 'searching by tag and CVE' => sub {
	my %id_from;
	foreach
		my $alert ( [ '192.0.2.1', 'CVE-2021-44228' ], [ '192.0.2.2', 'CVE-2014-0160' ], [ '192.0.2.3', 'derp' ] )
	{
		my ( $src_ip, $signature ) = @{$alert};
		$id_from{$src_ip} = $lilith->insert_alert(
			type => 'suricata',
			row  => {
				instance  => 'foo-pie',
				host      => 'sensor1',
				timestamp => '2026-01-01T00:00:00Z',
				event_id  => $src_ip,
				src_ip    => $src_ip,
				raw       => '{"alert":{"signature":"' . $signature . '"}}',
			},
		);
	} ## end foreach my $alert ( [ '192.0.2.1', 'CVE-2021-44228'...])
	my $found_by = sub {
		return [ map { $_->{src_ip} } @{ $lilith->search( no_time => 1, order_by => 'id', @_ ) } ];
	};

	# one with a comma can not be searched for, as search() splits on those
	foreach my $tag ( grep { $_ !~ /,/ } @awkward ) {
		( my $printable = $tag ) =~ s/([^ -~])/sprintf( '\\x{%x}', ord($1) )/ge;
		is_deeply( $found_by->( shodan_src_tag => $tag ), ['192.0.2.1'], 'the tag "' . $printable . '"' );
	}
	is_deeply( $found_by->( shodan_src_tag => 'derp' ),   [],                           'a tag nothing has' );
	is_deeply( $found_by->( shodan_src_tag => '!plain' ), [ '192.0.2.2', '192.0.2.3' ], 'a negated tag' );
	is_deeply(
		$found_by->( cve => [ 'CVE-2021-44228', 'CVE-2014-0160' ] ),
		[ '192.0.2.1', '192.0.2.2' ],
		'either of two CVEs'
	);
	is_deeply( $found_by->( cve => '!CVE-2021-44228' ), [ '192.0.2.2', '192.0.2.3' ], 'a negated CVE' );

	$lilith->_auto_mark( [ map { { id => $id_from{$_} } } ( '192.0.2.1', '192.0.2.3' ) ], $dbh, 'suricata_alerts' );
	is_deeply(
		$dbh->selectcol_arrayref(
			'select host(src_ip) from suricata_alerts where auto_escalated is not null order by id;'),
		[ '192.0.2.1', '192.0.2.3' ],
		'alerts marked by a list of IDs'
	);
}; ## end 'searching by tag and CVE' => sub

subtest 'the tables of a auto escalation rule' => sub {
	my %rule = ( match => { field => 'signature', op => 'exists' }, actions => [ { escalate_to => ['1'] } ] );

	my $id = $lilith->auto_escalation_create( name => 'foo', rule => \%rule, tables => [ 'cape', 'sagan' ] );
	is_deeply( $lilith->auto_escalation_get($id)->{tables}, [ 'cape', 'sagan' ], 'created with' );
	is_deeply( $lilith->auto_escalations->[0]{tables},      [ 'cape', 'sagan' ], 'and listed with' );

	$lilith->auto_escalation_update( id => $id, priority => 3 );
	is_deeply( $lilith->auto_escalation_get($id)->{tables}, [ 'cape', 'sagan' ], 'kept when not given' );

	$lilith->auto_escalation_update( id => $id, tables => ['baphomet'] );
	is_deeply( $lilith->auto_escalation_get($id)->{tables}, ['baphomet'], 'replaced when they are' );
}; ## end 'the tables of a auto escalation rule' => sub

subtest 'the restrictions of a receiver key' => sub {

	# whether a key may be used from a address, and for a instance
	my $may = sub {
		my ( $new, $ip, $instance ) = @_;
		my $key = $lilith->receiver_apikey_auth( apikey => $new->{apikey}, ip => $ip );
		return $key && $lilith->receiver_apikey_instance_ok( $key, $instance ) ? 1 : 0;
	};

	my %unrestricted = (
		'not given' => {},
		'undef'     => { allowed_ips => undef, allowed_instances => undef },
		'empty'     => { allowed_ips => [],    allowed_instances => [] },
	);
	foreach my $how ( sort( keys(%unrestricted) ) ) {
		my $new = $lilith->receiver_apikey_create( name => $how, %{ $unrestricted{$how} } );
		is( $may->( $new, '192.0.2.1', 'foo-pie' ), 1, $how . ' is no restriction' );
	}

	my @ips       = ( '10.0.0.0/8', '2001:db8::/32' );
	my @instances = ( 'foo-*',      "caf\x{e9}" );
	my $new       = $lilith->receiver_apikey_create(
		name              => 'restricted',
		allowed_ips       => \@ips,
		allowed_instances => \@instances
	);
	my $restrictions = sub {
		my $key = $lilith->receiver_apikey_get( $new->{id} );
		return [ $key->{allowed_ips}, $key->{allowed_instances} ];
	};
	is_deeply( $restrictions->(), [ \@ips, \@instances ], 'stored as given' );
	is( $may->( $new, '10.1.2.3',    'foo-pie' ),   1, 'a allowed address and instance' );
	is( $may->( $new, '2001:db8::1', "caf\x{e9}" ), 1, 'and another' );
	is( $may->( $new, '192.0.2.1',   'foo-pie' ),   0, 'a address that is not' );
	is( $may->( $new, '10.1.2.3',    'bar-pie' ),   0, 'a instance that is not' );

	$lilith->receiver_apikey_update( id => $new->{id}, description => 'derp' );
	is_deeply( $restrictions->(), [ \@ips, \@instances ], 'kept when not given' );

	$lilith->receiver_apikey_update( id => $new->{id}, allowed_ips => [] );
	is( $may->( $new, '192.0.2.1', 'foo-pie' ), 1, 'cleared by a empty list' );
	is( $may->( $new, '192.0.2.1', 'bar-pie' ), 0, 'which leaves the other be' );

	# DBI warns of what the database refuses as well as dying
	local $SIG{__WARN__} = sub { };

	# ignoring it would make a key with no restriction, when one was asked for
	ok( !eval { $lilith->receiver_apikey_create( name => 'string', allowed_ips => '10.0.0.0/8' ); 1; },
		'a string rather than a list is refused' );
	ok( !eval { $lilith->receiver_apikey_create( name => 'derp', allowed_ips => ['derp'] ); 1; },
		'as is something that is not a address' );
	is_deeply( [ grep { $_->{name} =~ /^(?:string|derp)$/ } @{ $lilith->receiver_apikeys } ],
		[], 'neither making a key' );
}; ## end 'the restrictions of a receiver key' => sub

done_testing;
