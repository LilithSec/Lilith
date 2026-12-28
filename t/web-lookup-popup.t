#!perl
use 5.006;
use strict;
use warnings;
use utf8;
use Test::More;
use Mojo::DOM ();
use lib 't/lib';
use TestWeb qw( make_app );

# The lookup popups, which are HTML when a lookup is asked for with html=1.

use_ok('Lilith::Web') or BAIL_OUT('Lilith::Web failed to load');

my $t   = make_app("enable_shodan = true\ndomaininfo_cache = true\ndomaininfo_cache_ttl = 600\n");
my $app = $t->app;
my $c   = $app->build_controller;

# The rows of the tables in a popup as { label => value }, and its DOM.
sub popup {
	my ( $template, $info ) = @_;

	my $dom = Mojo::DOM->new( $c->render_to_string( 'lookup/' . $template, layout => undef, info => $info ) );
	my %rows;
	foreach my $row ( $dom->find('tr')->each ) {
		( my $value = $row->at('td')->all_text ) =~ s/^\s+|\s+$//g;
		$rows{ $row->at('th')->text } = $value;
	}
	return ( \%rows, $dom );
} ## end sub popup

# ---------------------------------------------------------------------------
# 1.  JSON unless asked for HTML, with errors JSON either way
# ---------------------------------------------------------------------------

{
	$app->domaininfo_cache->{'seeded.example'} = {
		time => time(),
		data => {
			domain       => 'seeded.example',
			whois_domain => 'seeded.example',
			dns          => { A => ['192.0.2.5'] },
			whois        => 'some <whois>',
		}
	};

	$t->get_ok('/api/domaininfo/seeded.example')
		->status_is( 200, 'JSON by default' )
		->json_is( '/dns/A/0', '192.0.2.5', 'and it has what was found' );
	$t->get_ok('/api/domaininfo/seeded.example?html=1')
		->status_is(200)
		->content_type_like( qr{^text/html}, 'HTML with html set' )
		->content_like( qr/some &lt;whois&gt;/, 'with what was found escaped' )
		->element_exists_not( 'nav', 'and without the rest of the page' );
	$t->get_ok('/api/domaininfo/bad!domain?html=1')->status_is(400)->json_has( '/error', 'errors are still JSON' );
}

# ---------------------------------------------------------------------------
# 2.  IP info
# ---------------------------------------------------------------------------

{
	my $shodan = Lilith::Shodan::normalize(
		{
			org   => 'Example Org',
			tags  => ['honeypot'],
			ports => [443],
			vulns => { 'CVE-2021-44228' => { cvss => 10, summary => 'a summary' } },
			data  => [
				{
					port      => 443,
					transport => 'tcp',
					product   => 'nginx',
					data      => '<b>banner</b>',
					ssl       => { jarm => 'abc', dhparams => { bits => 1024 } },
				}
			],
		},
		'api',
		'192.0.2.1'
	);
	my ( $rows, $dom ) = popup( 'ip', { ip => '192.0.2.1', geo => { city => 'Testville' }, shodan => $shodan } );
	is( $rows->{city},        'Testville',   'the geo fields are shown' );
	is( $rows->{Org},         'Example Org', 'and what Shodan has' );
	is( $rows->{'DH params'}, '1024-bit',    'and that of its services' );
	like( $dom->to_string, qr/&lt;b&gt;banner/, 'banners are escaped' );
	is( $dom->at('a[href*="CVE-2021-44228"]')->attr('title'), 'a summary', 'CVEs link to their details' );
	is(
		$dom->at('a[href*="ssl.jarm"]')->attr('href'),
		'https://www.shodan.io/search?query=ssl.jarm%3Aabc',
		'fingerprints link to what shares them'
	);
	ok( $dom->at('.badge.bg-warning:not(a)'), 'tags are colored' );
	is( $dom->at('[data-neighborhood]')->attr('data-neighborhood'),
		'192.0.2.1', 'the neighborhood is asked for by address' );

	( $rows, $dom ) = popup( 'ip', { ip => '10.0.0.1', shodan => { skipped => 'private or reserved address' } } );
	like( $dom->all_text, qr/not queried — private or reserved address/, 'a skipped Shodan lookup says why' );
	ok( !$dom->at('[data-neighborhood]'), 'and has no neighborhood' );

	( $rows, $dom ) = popup( 'ip', { ip => '192.0.2.1', shodan => {}, shodan_error => '' } );
	unlike( $dom->all_text, qr/Shodan/, 'there is no Shodan part when it is off' );
}

# ---------------------------------------------------------------------------
# 3.  The neighborhood
# ---------------------------------------------------------------------------

{
	my ( $rows, $dom ) = popup( 'neighborhood', { available => 0 } );
	is( $dom->to_string, '', 'nothing is shown with nothing cached for the address' );

	( $rows, $dom ) = popup(
		'neighborhood',
		{
			available => 1,
			local     =>
				{ org => { value => 'Example Org', count => 1234567 }, ports => [ { value => 443, count => 1 } ] },
			shodan => {
				org =>
					{ query => 'Example Org', total => 1, products => [ { value => 'Apache httpd', count => 4 } ] },
				fingerprints => [ { label => 'HTML hash', filter => 'http.html_hash', value => 5, total => 0 } ],
			},
			shodan_capped => 1,
		}
	);
	my $text = $dom->all_text;
	like( $text, qr/1,234,567 hosts/,                'counts have thousands separators' );
	like( $text, qr/1 host\b/,                       'and one is not plural' );
	like( $text, qr/1 more fingerprint not counted/, 'the uncounted are mentioned' );
	unlike( $text, qr/HTML hash/, 'fingerprints nothing shares are left out' );
	ok( $dom->at('a[href="/shodan?port=443"]'), 'the cached ones link to the cache page' );
	is(
		$dom->at('a[href*="product"]')->attr('href'),
		'https://www.shodan.io/search?query=org%3A%22Example+Org%22+product%3A%22Apache+httpd%22',
		'product names are quoted for Shodan, as they may have spaces'
	);
}

# ---------------------------------------------------------------------------
# 4.  HTTPS info
# ---------------------------------------------------------------------------

{
	my ( $rows, $dom ) = popup(
		'https',
		{
			valid       => 0,
			valid_error => 'bad chain',
			expired     => 1,
			http_status => 301,
			http_reason => 'Moved',
			timed_out   => 1,
			cert        => { cn => 'a.example', sans => [ 'a.example', 'b.example' ], version => 3 },
		}
	);
	is( $rows->{'HTTP status'},               '301 Moved',            'the status has its reason' );
	is( $rows->{SANs},                        'a.example, b.example', 'lists are joined' );
	is( $rows->{Version},                     'v3',                   'the certificate is shown' );
	is( $rows->{'Validation error'},          'bad chain',            'as is why it is not valid' );
	is( $dom->find('.badge.bg-danger')->size, 2,                      'invalid and expired are both flagged' );
	ok( !exists( $rows->{Issuer} ), 'what was not found has no row' );

	( $rows, $dom ) = popup( 'https', { error => 'TCP connect failed' } );
	like( $dom->all_text, qr/TCP connect failed/, 'a failed connection is shown' );
	unlike( $dom->all_text, qr/Certificate/, 'without a certificate part' );
}

# ---------------------------------------------------------------------------
# 5.  Mail info
# ---------------------------------------------------------------------------

{
	my ( $rows, $dom ) = popup(
		'mail',
		{
			mx    => [ { preference => 10, exchange => 'mx.example' } ],
			spf   => { record => 'v=spf1 -all', result => 'fail', summary => { all => 'fail', dns_lookups => 0 } },
			dmarc => { record => 'v=DMARC1; p=reject', p => 'reject' },
			dkim  => { keys   => [ { selector => 's1', key_type => 'rsa', key_bits => 2048, revoked => 1 } ] },
		}
	);
	is( $rows->{10},                         'mx.example', 'MX records are by preference' );
	is( $rows->{'DNS lookups'},              0,            'a zero is shown' );
	is( $rows->{'Key size'},                 '2048 bits',  'DKIM keys are shown' );
	is( $dom->at('.badge.bg-danger')->text,  'FAIL',       'the SPF result is colored' );
	is( $dom->at('.badge.bg-success')->text, 'p=reject',   'as is the DMARC policy' );

	( $rows, $dom )
		= popup( 'mail',
			{ mx => [], spf => {}, dmarc => { note => 'none for a.example' }, dkim => { keys => [], probed => 1 } } );
	is( $rows->{MX}, '(none)', 'no MX records says so' );
	like( $dom->all_text, qr/no DMARC/,                   'as does no DMARC' );
	like( $dom->all_text, qr/supply a selector if known/, 'and no DKIM found by probing' );
}

done_testing;
