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
		$c->in_subprocess(
			sub { sleep(3); return 'done'; },
			sub {
				$c->render( text => $_[0] );
				$limit{sending} = $limit_of->($c);
			},
			sub { $c->render( text => 'failed: ' . $_[0], status => 500 ); },
		);
		$limit{waiting} = $limit_of->($c);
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

# however it goes there has to be an answer, as with the limit off a request that
# gets none is left waiting for good
my $has_temp_file = sub {
	my $file = File::Temp->new;
	print $file 'from the file';
	$file->flush;
	return sub { sleep(1); open( my $fh, '<', $file->filename ) or die($!); return scalar <$fh>; };
};
my %work = (
	works      => sub { return ( 'one', 'two' ); },
	dies       => sub { die("no such thing\n\n"); },
	killed     => sub { kill( 'KILL', $$ ); sleep(5); },
	unrendered => sub { return 'unrendered'; },
	template   => sub { return 'template'; },
	temp_file  => $has_temp_file->(),
);
$web->app->routes->get(
	'/answer/:how' => sub {
		my ($c) = @_;
		$c->in_subprocess(
			delete( $work{ $c->param('how') } ),
			sub {
				die('secret') if $_[0] eq 'unrendered';
				return $c->render( inline => '<%= $not_there %>' ) if $_[0] eq 'template';
				$c->render( text => join( ' ', @_ ) );
			},
			sub { $c->render( text => 'failed: ' . $_[0], status => 502 ); },
		);
	}
);
$web->get_ok('/answer/works')->status_is(200)->content_is( 'one two', 'what the work returned is passed on' );
$web->get_ok('/answer/dies')->status_is(502)->content_is( 'failed: no such thing', 'why it died is passed on trimmed' );
$web->get_ok('/answer/killed')->status_is(502)
	->content_like( qr/^failed: subprocess failed: ./, 'a killed subprocess is a failure' );
$web->get_ok('/answer/temp_file')->status_is(200)
	->content_is( 'from the file', 'a temp file only the work uses is still there for it' );
for my $how (qw( unrendered template )) {
	$web->get_ok( '/answer/' . $how )->status_is(500)
		->json_is( '' => { error => 'could not show the result, see the log for why' }, $how . ' is still answered' );
}

done_testing();
