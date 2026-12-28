#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';
use TestWeb qw( make_app );

# The search page's results table: which columns each table has, and the cells
# that are more than the value of the field.

use_ok('Lilith::Web') or BAIL_OUT('Lilith::Web failed to load');

my $t = make_app("enable_shodan = true\n");

my %row = (
	id             => 5,
	instance       => 'foo-pie',
	instance_host  => 'sensor.example',
	host           => 'box.example',
	src_ip         => '192.0.2.1',
	src_port       => 1234,
	dest_ip        => '192.0.2.2',
	dest_port      => 443,
	classification => 'Misc Attack',
	signature      => 'a <signature>',
	gid            => 1,
	sid            => 2,
	rev            => 3,
	md5            => 'a' x 32,
	sha256         => 'b' x 64,
	bucket_count   => 4,
	raw            => '{"alert":{"metadata":{"cve":["CVE_2021_44228"]}}}',
);

no warnings qw( redefine once );
local *Lilith::search              = sub { return [ {%row}, { id => 6, raw => '{}' } ]; };
local *Lilith::shodan_cache_badges = sub {
	return {
		'192.0.2.2' => {
			tags          => [],
			ports         => [443],
			vulns         => 1,
			vuln_ids      => ['CVE-2021-44228'],
			port_products => ['443 nginx 1.18'],
		}
	};
}; ## end *Lilith::shodan_cache_badges = sub
use warnings qw( redefine once );

# The page's DOM, and the first row as { heading => text }.
sub results {
	my ($query) = @_;

	$t->get_ok( '/search?search=1&' . $query )->status_is( 200, $query . ' renders' );
	my $dom      = $t->tx->res->dom->at('#search-results');
	my @headings = $dom->find('th')->map('text')->each;
	my %cells;
	@cells{@headings} = map {
		( my $text = $_->all_text ) =~ s/\s+/ /g;
		$text =~ s/^ | $//g;
		$text;
	} $dom->at('tbody tr')->find('td')->each;
	is( $dom->find('tbody tr')->last->find('td')->size, scalar(@headings), 'a row with nothing set has every cell' );
	return ( $dom, \%cells, join( ' ', @headings ) );
} ## end sub results

{
	my ( $dom, $cells, $headings ) = results('table=suricata');
	is(
		$headings,
		'ID Timestamp Instance Host If Src IP Sport Dst IP Dport Proto AProto Class Signature Rule',
		'the suricata columns'
	);
	is( $cells->{Host},      'box.example',           'the host' );
	is( $cells->{Class},     'MiscAtk',               'the class is shortened' );
	is( $cells->{Signature}, 'a <signature>',         'the signature' );
	is( $cells->{Rule},      '1:2:3',                 'the rule' );
	is( $cells->{Sport},     '1234',                  'a port with nothing cached is as is' );
	is( $cells->{Dport},     '443 (nginx 1.18) open', 'and one with has what is on it, and that it is open' );
	like( $cells->{'Dst IP'}, qr/CVE match$/, 'the end the rule CVE applies to is badged' );
	unlike( $cells->{'Src IP'}, qr/CVE match/, 'and the other is not' );
	is( $dom->at('a[data-filter="port"][data-value="443"]')->text,         '443', 'ports filter for either end' );
	is( $dom->find('th.col-host, tbody tr:first-child td.col-host')->size, 2,     'the host column can be hidden' );
}

{
	my ( $dom, $cells, $headings ) = results('table=sagan');
	is(
		$headings,
		'ID Timestamp Instance Instance Host Src IP Sport Host Program Facility Level Priority Class Signature Rule',
		'the sagan columns'
	);
	is( $dom->at('tbody td.col-host')->all_text, 'sensor.example', 'the instance host is the one that can be hidden' );
	is( $cells->{Host},                          'box.example',    'and not the host' );
}

{
	my ( $dom, $cells, $headings ) = results('table=cape');
	is( $headings, 'ID Instance Instance Host Target Malscore Package Size MD5 SHA256 Subbed From',
		'the cape columns' );
	is( length( $cells->{SHA256} ), 17, 'the SHA256 is shortened' );
}

{
	my ( $dom, $cells, $headings ) = results('table=baphomet');
	is(
		$headings,
		'ID Timestamp Instance Host Event Src IP Sport Dst IP Dport User Subjects Severity Class Signature',
		'the baphomet columns'
	);
	is( $cells->{Dport}, '443 (nginx 1.18)', 'only suricata says if a port is open' );

	( $dom, $cells, $headings ) = results('table=baphomet&bucket=1');
	like( $headings, qr/ Count$/, 'and a count when bucketed' );
	is( $cells->{Count}, 4, 'which is how many the row is for' );
	like( $dom->at('.bucket-count a')->attr('href'), qr/instance=foo-pie/, 'and links to them' );
}

done_testing;
