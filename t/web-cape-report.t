#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use Mojo::Server::Daemon ();
use Mojolicious          ();
use Test::Mojo;
use lib 't/lib';
use TestWeb qw( make_app );

# The detonation report of a CAPE event. It may have a script from the sample in it,
# so it is only ever to be sent with a policy that keeps it away from Lilith.

$ENV{MOJO_LOG_LEVEL} = 'fatal';

# ---------------------------------------------------------------------------
# A stand in for what serves the results, in a child as they are fetched by one
# ---------------------------------------------------------------------------

my $report = '<!DOCTYPE html><html><head><style>b{}</style></head><body><script>alert(1)</script></body></html>';
my %files  = (
	''                             => [ 'application/json', '["reports/report.html","shots/0001.jpg"]' ],
	'/reports/report.html'         => [ 'text/html',        $report ],
	'/reports/summary-report.html' => [ 'text/html',        $report ],
	'/reports/lite.json'           => [ 'application/json', '{}' ],
	'/shots/0001.jpg'              => [ 'image/jpeg',       'JFIF' ],
);

my $cape = Mojolicious->new;
$cape->log->level('fatal');
$cape->routes->any(
	'/*whatever' => sub {
		my ($c) = @_;
		( my $path = $c->req->url->path->to_string ) =~ s{^/results/7}{};
		return $c->render( text => 'no', status => 404 ) if !$files{$path};
		$c->res->headers->content_type( $files{$path}[0] );
		$c->render( data => $files{$path}[1] );
	}
);
my $daemon = Mojo::Server::Daemon->new( app => $cape, silent => 1, listen => ['http://127.0.0.1'] );
$daemon->start;
my $port  = $daemon->ports->[0];
my $child = fork();
die($!) unless defined($child);
if ( !$child ) {
	$daemon->ioloop->start;
	require POSIX;
	POSIX::_exit(0);
}
$daemon->stop;
END { local $?; kill( 'KILL', $child ) if $child; }

no warnings qw( redefine once );
local *Lilith::search = sub { return [ { id => 1, instance => 'cape', task => 7, raw => '{}' } ]; };
use warnings qw( redefine once );

my $config = "[cape_servers.cape]\nurl = \"http://127.0.0.1:$port\"\n";
my $t      = make_app($config);

# ---------------------------------------------------------------------------
# The report
# ---------------------------------------------------------------------------

foreach my $name (qw( report summary-report )) {
	$t->get_ok( '/event/cape/1/cape_result/reports/' . $name . '.html' )
		->status_is(200)
		->content_type_like(qr{^text/html})
		->content_is( $report, $name . '.html is as CAPE made it' );

	my %policy = map { split( / /, $_, 2 ) } split( /; /, $t->tx->res->headers->content_security_policy // '' );
	my %may    = map { $_ => 1 } split( / /, $policy{sandbox} // '' );

	ok( exists( $policy{sandbox} ), 'it is sandboxed' );
	ok( $may{'allow-scripts'},      '... with scripts, which its tabs need' );

	# With this it would be as if there was no sandbox, as a script could then do
	# anything that whoever is looking at it could.
	ok( !$may{'allow-same-origin'}, '... but not as being from Lilith' );
	ok( !$may{$_},                  '... nor with ' . $_ )
		foreach (qw( allow-forms allow-top-navigation allow-top-navigation-by-user-activation allow-modals ));

	is( $policy{'default-src'}, q{'none'},          'nothing is to be fetched' );
	is( $policy{'script-src'},  q{'unsafe-inline'}, '... for scripts, only what is in it' );
	is( $policy{'style-src'},   q{'unsafe-inline'}, '... the same for styles' );
	is( $policy{$_},            'data:',            '... and for ' . $_ ) foreach (qw( img-src font-src ));
} ## end foreach my $name (qw( report summary-report ))

$t->get_ok( '/event/cape/1/cape_result/' . $_ )
	->status_is(200)
	->header_is( 'Content-Security-Policy' => undef, $_ . ' needs none of that' )
	foreach (qw( reports/lite.json shots/0001.jpg ));

# ---------------------------------------------------------------------------
# What the event page goes by
# ---------------------------------------------------------------------------

$t->get_ok('/event/cape/1/cape_results')
	->status_is(200)
	->json_is( '/report_available', 1, 'the page is told there is a report' )
	->json_hasnt( '/web_report_url', '... and of no CAPE web UI, with none configured' );

make_app( $config . "web_url = \"https://cape.example.com/\"\n" )
	->get_ok('/event/cape/1/cape_results')
	->json_is( '/report_available', 1, 'with a web_url the page is still told of the report' )
	->json_is( '/web_report_url',   'https://cape.example.com/analysis/7/', '... as well as of the one there' );

$t->get_ok('/event/cape/1')
	->status_is(200)
	->element_exists( '#cape-results #cape-results-body',   'the page has a place for the results' )
	->element_exists( '#cape-results #cape-results-status', '... and for how many screenshots there are' );

$t->get_ok('/event/cape/1/cape_results?html=1')
	->status_is(200)
	->content_type_like( qr{^text/html}, 'what goes there is HTML' )
	->element_exists('#cape-report-btn')
	->element_exists( 'a[href="/event/cape/1/cape_result/reports/report.html"]', 'it has a link to the report' )
	->element_exists( '#cape-report iframe[sandbox]',                            '... and a sandboxed place for it' )
	->element_exists_not( '#cape-report iframe[src]',             '... which does not fetch it until asked' )
	->element_exists_not( 'iframe[sandbox~="allow-same-origin"]', '... nor have it as being from Lilith' );

done_testing;
