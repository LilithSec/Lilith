#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use File::Temp ();

# Actions that take longer than the server lets a connection be idle for. The
# limit is lowered to a second so that this does not take long.
BEGIN {
	$ENV{MOJO_INACTIVITY_TIMEOUT} = 1;
	$ENV{MOJO_LOG_LEVEL}          = 'fatal';
}

use Lilith      ();
use Mojo::IOLoop ();
use Test::Mojo  ();

my $config = File::Temp->new( SUFFIX => '.toml' );
print $config <<'CONFIG';
dsn = "dbi:Pg:dbname=none"
escalation_enable = true
escalation_manage_enable = true
[virani.foo-pie]
url = "http://127.0.0.1:1/"
CONFIG
close($config);
$ENV{LILITH_CONFIG} = $config->filename;

# the browser's side of it is to wait
my $web = Test::Mojo->new('Lilith::Web');
$web->ua->inactivity_timeout(30);

{
	no warnings qw( redefine once );
	*Lilith::escalate        = sub { sleep(3); return [ { status => 'sent' } ]; };
	*Lilith::escalation_test = sub { sleep(3); return { sent => 1 }; };
}

$web->post_ok( '/api/escalation/escalate' => json => { table => 'suricata', id => 1, target_ids => [1] } )
	->status_is(200)->json_is( '/results/0/status', 'sent', 'a slow escalation is answered' );
$web->post_ok('/api/escalation/targets/1/test')->status_is(200)
	->json_is( '/payload/sent', 1, 'a slow target test is answered' );

# the helper itself, on a route that notes what the limit is at each step
my %limit;
my $limit_of = sub { return Mojo::IOLoop->stream( $_[0]->tx->connection )->timeout; };
$web->app->routes->get(
	'/slow' => sub {
		my ($c) = @_;
		$limit{before} = $limit_of->($c);
		$c->wait_for_subprocess;
		$limit{waiting} = $limit_of->($c);
		Mojo::IOLoop->subprocess(
			sub { sleep(3); return 'done'; },
			sub {
				$c->render( text => $_[2] );
				$limit{sending} = $limit_of->($c);
			}
		);
	}
);
$web->app->routes->get(
	'/pcap' => sub {
		$_[0]->virani_stream_pcap(
			sub {
				sleep(3);
				open( my $fh, '>', $_[0] ) or die($!);
				print $fh 'x' x 2_000_000;
				close($fh);
			},
			'foo.pcap'
		);
	}
);
$web->app->routes->get( '/quick' => sub { $limit{next_request} = $limit_of->( $_[0] ); $_[0]->render( text => 'ok' ); } );

$web->get_ok('/slow')->status_is(200)->content_is('done');
$web->get_ok('/quick')->status_is(200);
is_deeply(
	\%limit,
	{ before => 1, waiting => 0, sending => 1, next_request => 1 },
	'the limit is only off while waiting'
);

$web->get_ok('/pcap')->status_is(200);
is( length( $web->tx->res->body ), 2_000_000, 'a slow PCAP arrives whole' );

done_testing();
