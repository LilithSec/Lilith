#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith                 ();
use Lilith::CLI            ();
use Lilith::Schema         ();
use DBIx::Class::Migration ();
use JSON                   ();

# Lilith::prune and `lilith prune` against a real PostgreSQL server: TestPG
# initdb's a throwaway cluster and the schema is deployed into it.
use TestPG ();

Lilith::CLI->set_env_defaults;

plan skip_all => 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found'
	unless TestPG->bindir;

use_ok('Lilith::CLI::Command::Prune') or BAIL_OUT('Prune failed to load');

my $pg = eval { TestPG->new };
BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

DBIx::Class::Migration->new(
	schema_class => 'Lilith::Schema',
	schema_args  => [ $pg->dsn, $pg->user, $pg->pass ],
)->dbic_dh->install;

my $lilith = Lilith->new( dsn => $pg->dsn, user => $pg->user, pass => $pg->pass );
my $dbh    = $pg->dbh;

my %cfg;
{
	no warnings qw(redefine once);
	*Lilith::CLI::Command::config = sub { return \%cfg };
	*Lilith::CLI::Command::lilith = sub { return $lilith };
}

# Run the command with the given options, capturing what it printed.
sub run_cmd {
	my (%opt) = @_;

	$opt{output} = 'json' unless exists $opt{output};

	my $cmd = bless {}, 'Lilith::CLI::Command::Prune';
	my $out = '';
	open( my $fh, '>', \$out ) or die $!;
	my $old = select($fh);
	eval { $cmd->execute( \%opt, [] ) };
	my $err = $@;
	select($old);
	close($fh);

	return ( $out, $err );
} ## end sub run_cmd

# Empty every alert table and load a known set of rows. Ages are in days; an
# undef age leaves the time column NULL.
sub load_rows {
	$dbh->do("truncate $_\_alerts") for qw(suricata sagan cape baphomet);

	for my $age ( 1, 29, 31, 400 ) {
		$dbh->do(
			q{insert into suricata_alerts (instance,host,timestamp,event_id,raw)
			  values ('s1','s1.example.org',now() - (? || ' days')::interval,'e','{}')}, undef, $age
		);
		$dbh->do(
			q{insert into baphomet_alerts (instance,host,timestamp,event_id,event_type,raw)
			  values ('b1','b1.example.org',now() - (? || ' days')::interval,'e','alert','{}')}, undef, $age
		);
	} ## end for my $age ( 1, 29, 31, 400 )

	# sagan: one new, one old, one with no timestamp at all
	for my $age ( 1, 40, undef ) {
		$dbh->do(
			q{insert into sagan_alerts (instance,instance_host,timestamp,event_id,raw)
			  values ('g1','g1.example.org',now() - (? || ' days')::interval,'e','{}')}, undef, $age
		);
	}

	# cape: [ stop age, start age ]
	for my $ages ( [ 1, 1 ], [ 50, 50 ], [ undef, 50 ], [ undef, 2 ], [ undef, undef ] ) {
		$dbh->do(
			q{insert into cape_alerts (instance,instance_host,target,malscore,stop,start,raw)
			  values ('c1','c1.example.org','t.msi',1,
			          now() - (? || ' days')::interval, now() - (? || ' days')::interval,'{}')},
			undef, @{$ages}
		);
	}

	return;
} ## end sub load_rows

sub counts {
	return { map { $_ => ( $dbh->selectrow_array("select count(*) from $_\_alerts") )[0] + 0 }
			qw(suricata sagan cape baphomet) };
}

my %expected_removed = ( suricata => 2, baphomet => 2, sagan => 1, cape => 2 );

# ---------------------------------------------------------------------------
# The method
# ---------------------------------------------------------------------------

load_rows();
my $dry = $lilith->prune( days => 30, dry_run => 1 );
is_deeply( $dry->{tables}, \%expected_removed, 'dry run counts what is older than 30 days, per table' );
ok( defined $dry->{cutoff} && $dry->{cutoff} ne '', 'dry run reports the cutoff' );
is_deeply( counts(), { suricata => 4, baphomet => 4, sagan => 3, cape => 5 }, 'dry run deletes nothing' );

# a batch size of 1 makes the delete loop go round once per row
my $pruned = $lilith->prune( days => 30, batch_size => 1 );
is_deeply( $pruned->{tables}, \%expected_removed, 'deletes what is older than 30 days, per table' );
is_deeply(
	counts(),
	{ suricata => 2, baphomet => 2, sagan => 2, cape => 3 },
	'rows inside the window and rows with no time are kept'
);
is( $dbh->selectrow_array('select count(*) from cape_alerts where stop is null and start is null') + 0,
	1, 'a cape row with neither stop nor start is kept' );

load_rows();
$pruned = $lilith->prune( days => 30, tables => ['suricata'] );
is_deeply( $pruned->{tables}, { suricata => 2 }, 'tables limits what is pruned' );
is( counts()->{baphomet}, 4, 'tables not named are left alone' );

for my $bad ( 0, -1, 'x', undef ) {
	eval { $lilith->prune( days => $bad ) };
	like( $@, qr/days is not a positive integer/, 'days ' . ( defined $bad ? "'$bad'" : 'undef' ) . ' dies' );
}
eval { $lilith->prune( days => 30, tables => ['nope'] ) };
like( $@, qr/not a known table type/, 'an unknown table dies' );

# ---------------------------------------------------------------------------
# The command: -d, then prune_days, then 30
# ---------------------------------------------------------------------------

load_rows();
my ( $out, $err ) = run_cmd( dry_run => 1 );
is( $err, '', 'default run does not die' );
my $json = JSON->new->decode($out);
is( $json->{days},    30, 'defaults to 30 days' );
is( $json->{dry_run}, 1,  'dry_run is reported' );
is_deeply( $json->{tables}, \%expected_removed, 'dry run counts per table' );

%cfg = ( prune_days => 2 );
( $out, $err ) = run_cmd( dry_run => 1 );
$json = JSON->new->decode($out);
is( $json->{days},             2, 'prune_days from the config is used' );
is( $json->{tables}{suricata}, 3, 'and changes what counts as old' );

( $out, $err ) = run_cmd( dry_run => 1, d => 365 );
$json = JSON->new->decode($out);
is( $json->{days},             365, '-d wins over prune_days' );
is( $json->{tables}{suricata}, 1,   'and changes what counts as old' );

%cfg = ( prune_days => 0 );
( $out, $err ) = run_cmd();
like( $err, qr/^prune_days must be a positive integer/, 'prune_days 0 is refused' );
is( counts()->{suricata}, 4, 'and nothing was deleted' );

%cfg = ();
( $out, $err ) = run_cmd( d => 'abc' );
like( $err, qr/^-d must be a positive integer/, 'a bad -d is refused' );

( $out, $err ) = run_cmd( t => ['sagan'] );
is( $err, '', 'a real run does not die' );
$json = JSON->new->decode($out);
is_deeply( $json->{tables}, { sagan => 1 }, '-t limits what is pruned' );
is( counts()->{sagan}, 2, 'and the old sagan row is gone' );

( $out, $err ) = run_cmd( output => 'table' );
is( $err, '', 'table output does not die' );
like( $out, qr/kept 30 days; cutoff: /, 'table output ends with the cutoff line' );

done_testing();
