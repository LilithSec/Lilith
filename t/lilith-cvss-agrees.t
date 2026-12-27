#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith                 ();
use Lilith::Schema         ();
use DBIx::Class::Migration ();

# That the worst CVSS of a host is the same wherever it is shown, against a real
# PostgreSQL server: on its badge, by the search filters, on the dashboard, and
# in the cache's stats. The dashboard works it out in its own way.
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

# what CVEDB has, one it has with no score and one it does not have among them
my %cvedb = (
	'CVE-2020-0000' => 0,
	'CVE-2020-0039' => 3.9,
	'CVE-2020-0040' => 4.0,
	'CVE-2020-0069' => 6.9,
	'CVE-2020-0070' => 7.0,
	'CVE-2020-0089' => 8.9,
	'CVE-2020-0090' => 9.0,
	'CVE-2020-0100' => 10,
	'CVE-2020-9998' => undef,
);
$dbh->do( 'insert into cvedb_cache ( cve, found, fetched, cvss ) values ( ?, true, now(), ? );', undef, $_, $cvedb{$_} )
	foreach sort keys %cvedb;
my @cves = ( ( sort keys %cvedb ), 'CVE-2020-9999' );

# A host for each of those CVEs, each pair of them, no list of them, and an empty
# one, with each of the scores Shodan may have sent of its own.
my @cve_lists = ( undef, [], map { [$_] } @cves );
foreach my $first ( 0 .. $#cves ) {
	push( @cve_lists, map { [ $cves[$first], $cves[$_] ] } ( $first + 1 .. $#cves ) );
}
my @ips;
foreach my $cves (@cve_lists) {
	foreach my $own_score ( undef, 2.5, 9.8 ) {
		push( @ips, '45.0.' . int( @ips / 250 ) . '.' . ( @ips % 250 + 1 ) );
		$dbh->do(
			q{insert into shodan_cache ( ip, source, found, fetched, vulns, max_cvss, raw )}
				. q{ values ( ?, 'api', true, now(), ?, ?, '{}' );},
			undef, $ips[-1], $cves, $own_score
		);
	}
} ## end foreach my $cves (@cve_lists)

# and one that was looked up with nothing found and one that never was
$dbh->do(q{insert into shodan_cache ( ip, source, found, fetched, raw ) values ( '45.1.0.1', 'api', false, now(), '{}' );});
push( @ips, '45.1.0.1', '45.1.0.2' );

# each in an alert either way around, one more than once so it is counted so
foreach my $ip ( @ips, $ips[0] ) {
	$dbh->do(
		q{insert into suricata_alerts ( instance, host, timestamp, event_id, src_ip, dest_ip )}
			. q{ values ( 'foo-pie', 'sensor1', now(), ?, ?, ? );},
		undef, $ip, $ip, $ip
	);
}

my $badges = $lilith->shodan_cache_badges( ips => \@ips, source => 'api', ttl => 3600 );

# the band of the dashboard that a badge's score belongs in
sub band {
	my ($ip) = @_;
	return 'Not looked up' if !$badges->{$ip};
	my $score = $badges->{$ip}{max_cvss};
	return
		  !defined($score) ? 'None known'
		: $score >= 9      ? 'Critical (9+)'
		: $score >= 7      ? 'High (7-8.9)'
		: $score >= 4      ? 'Medium (4-6.9)'
		:                    'Low (<4)';
} ## end sub band

my %expected;
$expected{ band($_) }++ foreach ( @ips, $ips[0] );
is( scalar( keys %expected ), 6, 'there is a host for every band' );

foreach my $end ( 'src', 'dest' ) {
	my $column = 'shodan_' . $end . '_cvss';

	my %got = map { $_->{value} => $_->{count} } @{ $lilith->stats->top( table => 'suricata', column => $column ) };
	is_deeply( \%got, \%expected, $column . ' of the dashboard counts what the badges say' );

	my %over_time;
	$over_time{ $_->{group} } += $_->{count}
		foreach @{ $lilith->stats->timeseries( table => 'suricata', group_by => $column, top_groups => 10 ) };
	is_deeply( \%over_time, \%expected, '... over time as well' );

	my $critical = $lilith->search( table => 'suricata', $column => '>=9' );
	is( scalar( @{$critical} ), $expected{'Critical (9+)'}, '... and a search finds as many critical ones' );
} ## end foreach my $end ( 'src', 'dest' )

# host by host, in case what is wrong with one makes up for another
my $stats = $lilith->stats;
my $rows  = $dbh->selectall_arrayref( 'select distinct event_id, '
		. $stats->_col_expr( 'suricata', 'shodan_src_cvss', {} )
		. ' from '
		. $stats->_from_frag( 'suricata', 'shodan_src_cvss' )
		. ';' );
is_deeply( { map { $_->[0] => $_->[1] } @{$rows} }, { map { $_ => band($_) } @ips }, 'each host is in the band of its badge' );

is(
	$lilith->shodan_cache_stats->{high_cvss},
	scalar( grep { band($_) eq 'Critical (9+)' } @ips ),
	'the stats of the cache count the critical hosts the same'
);

$lilith->_escalation_dbh->disconnect;
$dbh->disconnect;
$pg->stop;

done_testing();
