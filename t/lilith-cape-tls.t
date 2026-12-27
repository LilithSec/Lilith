#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use File::Temp            qw( tempdir );
use IO::Socket::SSL::Utils qw( CERT_create PEM_cert2file PEM_key2file );
use Mojo::File            qw( path );
use Mojo::Server::Daemon  ();
use Mojolicious           ();
use Test::Mojo            ();

use Lilith             ();
use Lilith::CapeSubmit ();

# Whether the certificate of a CAPE server is checked, both when submitting to it
# and when getting results from it, against a real HTTPS server. When it is and
# is no good, nothing may get as far as the server, the API key least of all.

my $dir = tempdir( CLEANUP => 1 );

# one certificate for localhost signed by a CA made for it, and one for another name
my ( $ca_cert, $ca_key ) = CERT_create( CA => 1, subject => { commonName => 'Test CA' } );
PEM_cert2file( $ca_cert, $dir . '/ca.pem' );
for my $name ( 'localhost', 'other.example.com' ) {
	my ( $cert, $key ) = CERT_create(
		issuer          => [ $ca_cert, $ca_key ],
		subject         => { commonName => $name },
		subjectAltNames => [ [ DNS => $name ] ],
	);
	PEM_cert2file( $cert, $dir . '/' . $name . '.crt' );
	PEM_key2file( $key, $dir . '/' . $name . '.key' );
}

# A CAPE server using the certificate for the given name, run in a child, that
# notes every request it gets in a file. Returns its port and the child's PID.
sub start_server {
	my ($name) = @_;

	my $app = Mojolicious->new;
	$app->log->level('fatal');
	$app->routes->any(
		'/*whatever' => { whatever => '' } => sub {
			my ($c) = @_;
			open( my $fh, '>>', $dir . '/requests' ) or die($!);
			print $fh join( ' ', $c->req->method, $c->req->url, $c->req->headers->authorization // '' ) . "\n";
			close($fh);
			$c->render( json => [] );
		}
	);
	my $daemon = Mojo::Server::Daemon->new(
		app    => $app,
		silent => 1,
		listen => [ 'https://127.0.0.1?cert=' . $dir . '/' . $name . '.crt&key=' . $dir . '/' . $name . '.key' ],
	);
	$daemon->start;
	my $port = $daemon->ports->[0];
	my $pid  = fork();
	die($!) unless defined($pid);
	if ( !$pid ) {
		$daemon->ioloop->start;
		require POSIX;
		POSIX::_exit(0);
	}
	$daemon->stop;
	return ( $port, $pid );
} ## end sub start_server

my ( $right_port, @children ) = start_server('localhost');
my ( $wrong_port, $child )    = start_server('other.example.com');
push( @children, $child );
END { local $?; kill( 'KILL', @children ) if @children; }

# What the server was sent since the last call, as a string.
sub requests {
	my $file = path( $dir . '/requests' );
	return '' unless -e $file;
	my $requests = $file->slurp;
	$file->remove;
	return $requests;
}

path( $dir . '/sample.exe' )->spew('MZ');

# Each as whether to verify, whether the CA is known, the port, and if it should
# get through.
my @cases = (
	[ 'not set, unknown CA',         undef, 0, $right_port, 1 ],
	[ 'not set, wrong name',         undef, 0, $wrong_port, 1 ],
	[ 'false, unknown CA',           0,     0, $right_port, 1 ],
	[ 'true, unknown CA',            1,     0, $right_port, 0 ],
	[ 'true, known CA',              1,     1, $right_port, 1 ],
	[ 'true, known CA, wrong name', 1,     1, $wrong_port, 0 ],
);
for my $case (@cases) {
	my ( $name, $verify, $ca_known, $port, $gets_through ) = @{$case};

	subtest 'verify_hostname ' . $name => sub {
		delete local $ENV{HTTPS_CA_FILE};
		delete local $ENV{PERL_LWP_SSL_CA_FILE};
		$ENV{PERL_LWP_SSL_CA_FILE} = $dir . '/ca.pem' if $ca_known;

		my $url    = 'https://localhost:' . $port;
		my $server = { url => $url . '/submit', apikey_needed => 1, apikey => 'sekrit' };
		$server->{verify_hostname} = $verify if defined($verify);

		my $result = Lilith::CapeSubmit->new( enabled => 1, servers => { cape => $server } )
			->submit( file => $dir . '/sample.exe' );
		is( $result->{status}, ( $gets_through ? 'ok' : 'error' ), 'submitting' );
		if ($gets_through) {
			like( requests(), qr/^POST \/submit Bearer sekrit$/, '... gets through' );
		} else {
			is( requests(), '', '... sends nothing' );
			like( $result->{error}, qr/certificate|hostname|verif/i, '... and says why' );
		}

		my $config = $dir . '/lilith.toml';
		path($config)
			->spew( qq{dsn = "dbi:Pg:dbname=none"\n[cape_servers.cape]\nurl = "$url"\napikey = "sekrit"\n}
				. ( defined($verify) ? 'verify_hostname = ' . ( $verify ? 'true' : 'false' ) . "\n" : '' ) );
		local $ENV{LILITH_CONFIG}  = $config;
		local $ENV{MOJO_LOG_LEVEL} = 'fatal';
		no warnings qw( redefine once );
		local *Lilith::search = sub { return [ { id => 1, instance => 'cape', task => 7, raw => '{}' } ]; };
		my $web = Test::Mojo->new('Lilith::Web');

		for my $page ( [ 'cape_results', '/results/7' ], [ 'cape_result/reports/report.html', '/results/7/reports/report.html' ] )
		{
			my ( $path, $asked ) = @{$page};
			$web->get_ok( '/event/cape/1/' . $path )->status_is( $gets_through ? 200 : 502 );
			if ($gets_through) {
				like( requests(), qr/^GET \Q$asked\E\?apikey=sekrit $/m, $path . ' gets through' );
			} else {
				is( requests(), '', $path . ' sends nothing' );
			}
		} ## end for my $page ( [ 'cape_results', '/results/7' ]...)
	}; ## end sub
} ## end for my $case (@cases)

done_testing();
