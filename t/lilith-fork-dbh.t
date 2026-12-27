#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith         ();
use Lilith::DBUtil ();
use Mojo::IOLoop   ();

# The cached database handles across a fork, against a real PostgreSQL server:
# a web subprocess must not use the connection of the worker that forked it.
use TestPG ();

plan skip_all => 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found'
	unless TestPG->bindir;

my $pg = eval { TestPG->new };
BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

my $lilith = Lilith->new( dsn => $pg->dsn, user => $pg->user, pass => $pg->pass );

# Both cached handles, by the name of what hands each out.
my %handle_from = (
	'Lilith'         => sub { return $lilith->_escalation_dbh },
	'Lilith::DBUtil' => sub {
		return Lilith::DBUtil::connect_cached_dbh( 'test', $pg->dsn, $pg->user, $pg->pass );
	},
);

# The PID of the PostgreSQL backend a handle is connected to, which is what
# tells one connection from another.
my $backend_pid = sub {
	my ($source) = @_;
	return ( $handle_from{$source}->()->selectrow_array('select pg_backend_pid();') )[0];
};

my $parent_backend = $backend_pid->('Lilith');
is( $backend_pid->('Lilith'),         $parent_backend, 'a process reuses its connection' );
is( $backend_pid->('Lilith::DBUtil'), $parent_backend, 'and both helpers share it' );

for my $source ( sort keys %handle_from ) {
	my ( $error, $child_backend );
	Mojo::IOLoop->subprocess(
		sub { return $backend_pid->($source) },
		sub {
			( undef, $error, $child_backend ) = @_;
			Mojo::IOLoop->stop;
		}
	);
	Mojo::IOLoop->start;

	ok( !$error, $source . ': the subprocess can query' ) or diag($error);
	like( $child_backend, qr/^[0-9]+$/, $source . ': and gets an answer' );
	isnt( $child_backend, $parent_backend, $source . ': over a connection of its own' );
	is( $backend_pid->($source), $parent_backend, $source . ': the parent keeps its connection' );
} ## end for my $source ( sort keys %handle_from )

$lilith->_escalation_dbh->disconnect;
$pg->stop;

done_testing();
