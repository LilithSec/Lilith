#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith::CLI::Command::Event ();
use Lilith::Schema              ();
use DBIx::Class::Migration      ();
use File::Temp                  ();
use Test::Mojo                  ();

# Opening the page of a event by its ID, against a real PostgreSQL server, as
# whether it is found is down to how its time compares there.
use TestPG ();

plan skip_all => 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found'
	unless TestPG->bindir;

my $pg = eval { TestPG->new };
BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

DBIx::Class::Migration->new(
	schema_class => 'Lilith::Schema',
	schema_args  => [ $pg->dsn, $pg->user, $pg->pass ],
)->dbic_dh->install;

my $config = File::Temp->new( SUFFIX => '.toml' );
print $config 'dsn="' . $pg->dsn . '"' . "\n" . 'user="' . $pg->user . '"' . "\n" . 'pass=""' . "\n";
close($config);
$ENV{LILITH_CONFIG}  = $config->filename;
$ENV{MOJO_LOG_LEVEL} = 'fatal';

my $dbh = $pg->dbh;
$dbh->do( q{insert into suricata_alerts ( instance, host, timestamp, event_id, signature )}
		. q{ values ( 'foo-pie', 'sensor1', now() - interval '3 years', 'e', 'three years old' );} );
$dbh->do( q{insert into cape_alerts ( instance, target, instance_host, malscore, start, raw )}
		. q{ values ( 'cape', 'unfinished.exe', 'sensor1', 1, now(), '{}' );} );

my $web = Test::Mojo->new('Lilith::Web');
$web->get_ok('/event/suricata/1')->status_is(200)
	->content_like( qr/three years old/, 'a event of any age is found' );
$web->get_ok('/event/cape/1')->status_is(200)
	->content_like( qr/unfinished\.exe/, 'as is a cape one with no stop time' );
$web->get_ok('/event/suricata/2')->status_is(200)
	->content_unlike( qr/three years old/, 'one that does not exist is not' );

# things the id filter of a search takes that are not a ID
foreach my $not_an_id ( ',', '>0', '!5', '1,2' ) {
	$web->get_ok( '/event/suricata/' . $not_an_id )->content_like( qr/invalid id/, $not_an_id . ' is refused' )
		->content_unlike( qr/three years old/, '... and finds nothing' );

	my $refused;
	no warnings qw( redefine once );
	local *Lilith::CLI::Command::Event::usage_error = sub { $refused = $_[1]; };
	Lilith::CLI::Command::Event->validate_args( { id => $not_an_id, buffer => 60 }, [] );
	like( $refused, qr/--id is set to "\Q$not_an_id\E" which is non-numeric/, '... by lilith event as well' );
} ## end foreach my $not_an_id ( ',', '>0', '!5', '1,2' )

$dbh->disconnect;
$pg->stop;

done_testing();
