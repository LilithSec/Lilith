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
use TOML::Tiny             ();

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

# ---------------------------------------------------------------------------
# Vacuuming
# ---------------------------------------------------------------------------

# The row estimate PostgreSQL holds for a table. load_rows truncates, which
# resets it to 0 or below, so above that means the table has been vacuumed or
# analyzed since. Autovacuum leaves tables this small alone.
sub estimate {
	my ($table) = @_;
	return $dbh->selectrow_array( 'select reltuples from pg_class where oid = ?::regclass', undef, $table . '_alerts' );
}

my %all_done = map { $_ => 'done' } qw(suricata sagan cape baphomet);

load_rows();
$pruned = $lilith->prune( days => 30 );
is_deeply( $pruned->{vacuum},        \%all_done, 'every pruned table is vacuumed by default' );
is_deeply( $pruned->{vacuum_errors}, {},         'without errors' );
is( estimate('suricata') + 0, 2, 'the row estimate is refreshed' );

# last_vacuum is only set by a real VACUUM, not by ANALYZE. It may take a moment
# to show on another connection.
my $last_vacuum;
for ( 1 .. 50 ) {
	($last_vacuum)
		= $dbh->selectrow_array(q{select last_vacuum from pg_stat_user_tables where relname = 'suricata_alerts'});
	last if defined $last_vacuum;
	select( undef, undef, undef, 0.1 );
}
ok( defined $last_vacuum, 'and it was a vacuum, not just an analyze' );

$pruned = $lilith->prune( days => 30 );
is( $pruned->{tables}{suricata}, 0, 'a second run has nothing to delete' );
is_deeply( $pruned->{vacuum}, \%all_done, 'and vacuums anyway' );

load_rows();
$pruned = $lilith->prune( days => 30, tables => ['suricata'] );
is_deeply( $pruned->{vacuum}, { suricata => 'done' }, 'only the tables pruned are vacuumed' );
cmp_ok( estimate('sagan'), '<=', 0, 'the others are left alone' );

load_rows();
$pruned = $lilith->prune( days => 30, vacuum => 0 );
is_deeply( $pruned->{tables}, \%expected_removed, 'vacuum off still deletes' );
is_deeply( $pruned->{vacuum}, {},                 'but reports no vacuum' );
cmp_ok( estimate('suricata'), '<=', 0, 'and does none' );

load_rows();
$pruned = $lilith->prune( days => 30, vacuum => 1, dry_run => 1 );
is_deeply( $pruned->{vacuum}, {}, 'a dry run never vacuums, even when asked to' );
cmp_ok( estimate('suricata'), '<=', 0, 'and does none' );

# The command: --vacuum or --no-vacuum, then prune_vacuum, then on. The config
# goes through the real TOML parser, as that is what decides how a boolean looks.
for my $case (
	[ '',                     {},              1, 'on by default' ],
	[ 'prune_vacuum = true',  {},              1, 'prune_vacuum true' ],
	[ 'prune_vacuum = false', {},              0, 'prune_vacuum false' ],
	[ 'prune_vacuum = false', { vacuum => 1 }, 1, '--vacuum wins over the config' ],
	[ 'prune_vacuum = true',  { vacuum => 0 }, 0, '--no-vacuum wins over the config' ],
	)
{
	my ( $toml, $options, $expected, $name ) = @{$case};
	%cfg = %{ TOML::Tiny::from_toml($toml) };
	( $out, $err ) = run_cmd( %{$options} );
	is( $err, '', $name . ' does not die' );
	is_deeply( JSON->new->decode($out)->{vacuum}, ( $expected ? \%all_done : {} ), $name );
} ## end for my $case ( [ '', {}, 1, 'on by default'...])

load_rows();
%cfg = %{ TOML::Tiny::from_toml('prune_vacuum = "false"') };
( $out, $err ) = run_cmd();
like( $err, qr/^prune_vacuum must be true or false, not "false"/, 'a prune_vacuum that is not a boolean is refused' );
is( counts()->{suricata}, 4, 'before anything is deleted' );
%cfg = ();

# The switch as really parsed off the command line.
for my $case ( [ [], undef ], [ ['--vacuum'], 1 ], [ ['--no-vacuum'], 0 ] ) {
	my ( $arguments, $expected ) = @{$case};
	my ( $command,   $parsed )   = Lilith::CLI::Command::Prune->prepare( Lilith::CLI->new, @{$arguments} );
	is( $parsed->{vacuum}, $expected, 'parsing "' . join( ' ', @{$arguments} ) . '"' );
}

( $out, $err ) = run_cmd( output => 'table' );
like( $out, qr/Vacuum/, 'the table has a vacuum column' );
like( $out, qr/done/,   'saying it was done' );
( $out, $err ) = run_cmd( output => 'table', vacuum => 0 );
unlike( $out, qr/vacuum/i, 'and has none with vacuuming off' );

# A vacuum that fails. This lock lets deletes through but not a vacuum.
load_rows();
$lilith->_escalation_dbh->do(q{set lock_timeout = '200ms'});
$dbh->begin_work;
$dbh->do('lock table suricata_alerts in share update exclusive mode');
( $out, $err ) = run_cmd();
$dbh->rollback;
$lilith->_escalation_dbh->do('reset lock_timeout');
like( $err, qr/^vacuuming suricata failed: .*lock timeout/, 'a failed vacuum dies' );
$json = JSON->new->decode($out);
is_deeply( $json->{tables}, \%expected_removed,                  'after reporting what was deleted' );
is_deeply( $json->{vacuum}, { %all_done, suricata => 'failed' }, 'and the other tables are still vacuumed' );
like( $json->{vacuum_errors}{suricata}, qr/lock timeout/, 'the report has the error too' );
is( counts()->{suricata}, 2, 'the deletes stand' );

# A role that may delete but not vacuum.
$dbh->do('create role pruner login');
$dbh->do('grant select, delete on all tables in schema public to pruner');
{
	my $owner_lilith = $lilith;
	$lilith = Lilith->new( dsn => $pg->dsn, user => 'pruner', pass => '' );

	load_rows();
	( $out, $err ) = run_cmd( output => 'table' );
	is( $err, '', 'not being allowed to vacuum does not die' );
	like( $out, qr/skipped/,                                                   'the tables are marked skipped' );
	like( $out, qr/^skipped: the database user may not vacuum those tables$/m, 'and it says why' );
	is( counts()->{suricata}, 2, 'the deletes went through' );
	cmp_ok( estimate('suricata'), '<=', 0, 'and nothing was vacuumed' );

	$dbh->do('alter table suricata_alerts owner to pruner');
	is_deeply(
		$lilith->prune( days => 30, tables => [ 'suricata', 'sagan' ] )->{vacuum},
		{ suricata => 'done', sagan => 'skipped' },
		'a table the role owns is vacuumed'
	);

	$dbh->do('alter database lilith owner to pruner');
	is( $lilith->prune( days => 30, tables => ['sagan'] )->{vacuum}{sagan},
		'done', 'as is any table when it owns the database' );
	is( estimate('sagan') + 0, 2, 'for real' );

	$lilith = $owner_lilith;
}

done_testing();
