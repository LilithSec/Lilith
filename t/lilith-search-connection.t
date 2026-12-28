#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use DBI                    ();
use Lilith                 ();
use Lilith::Schema         ();
use DBIx::Class::Migration ();

# search() goes through DBIx::Class, but on the connection everything else shares.
# This checks, against a real PostgreSQL server, that it does and that it leaves that
# connection as it was.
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
$lilith->insert_alert(
	type => 'suricata',
	row  => {
		instance  => 'foo-pie',
		host      => 'sensor1',
		timestamp => '2026-01-01T00:00:00Z',
		event_id  => 'e',
		src_ip    => '192.0.2.1',
		src_port  => 22,
		raw       => '{}',
	},
);
my $dbh = $lilith->_escalation_dbh;

# from here on, count the connections made
my $connections  = 0;
my $real_connect = \&DBD::Pg::dr::connect;
no warnings qw( redefine );
local *DBD::Pg::dr::connect = sub {
	$connections++;
	return $real_connect->(@_);
};
use warnings qw( redefine );

my $found_by = sub { return scalar( @{ $lilith->search( no_time => 1, @_ ) } ); };

# each a different statement, being for a different number of ports
is( $found_by->( src_port => [ 1 .. 21 + $_ ] ),     1, 'found with ' . ( 21 + $_ ) . ' ports' ) for ( 1 .. 5 );
is( $connections,                                    0, 'with out connecting again' );
is( scalar( keys( %{ $dbh->{CachedKids} || {} } ) ), 0, 'or leaving statements behind' );

{
	my @warnings;
	local $SIG{__WARN__} = sub { push( @warnings, @_ ); };
	ok( !eval { $found_by->( src_ip => 'derp' ); 1; }, 'one the database refuses dies' );
	like( $@, qr/invalid input syntax for type inet: "derp"/, '... saying why' );
	is_deeply( \@warnings, [], '... and is not warned of as well' );
}
is( $found_by->(), 1, 'the next one is fine' );

$lilith->_escalation_dbh;
ok( !$dbh->{HandleError}, 'DBIx::Class left no error handler on the handle' );
ok( $dbh->{PrintError},   'and errors are printed again for everything else' );
ok( $dbh->{RaiseError},   'and still died of' );
ok( $dbh->{AutoCommit},   'and it is not left in a transaction' );

# a child has to have a connection of its own, and leave that of the parent be
{
	my $child = fork();
	die($!) unless defined($child);
	if ( !$child ) {
		my $okay = eval { $found_by->() == 1 && $connections == 1 };
		require POSIX;
		POSIX::_exit( $okay ? 0 : 1 );
	}
	waitpid( $child, 0 );
	is( $?,            0, 'a child connects for itself' );
	is( $found_by->(), 1, 'and the parent carries on' );
	is( $connections,  0, '... with the one it had' );
}

# as when PostgreSQL is restarted
{
	my $other = DBI->connect( $pg->dsn, $pg->user, $pg->pass, { RaiseError => 1 } );
	$connections = 0;
	$other->do( 'select pg_terminate_backend(?);', undef, $dbh->{pg_pid} );
	is( $found_by->(), 1, 'a lost connection is made again' );
	is( $connections,  1, '... the once' );
}

done_testing;
