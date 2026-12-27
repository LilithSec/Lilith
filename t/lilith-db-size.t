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

# Lilith::db_size and `lilith db_size` against a real PostgreSQL server: TestPG
# initdb's a throwaway cluster and the schema is deployed into it.
use TestPG ();

Lilith::CLI->set_env_defaults;

use_ok('Lilith::CLI::Command::DbSize') or BAIL_OUT('DbSize failed to load');

# ---------------------------------------------------------------------------
# Readable sizes; needs no database
# ---------------------------------------------------------------------------

my @readable = (
	[ 0,              '0 B' ],
	[ 1023,           '1023 B' ],
	[ 1024,           '1.0 kB' ],
	[ 1536,           '1.5 kB' ],
	[ 1024**2 - 1,    '1.0 MB' ],
	[ 1024**2,        '1.0 MB' ],
	[ 1.5 * 1024**3,  '1.5 GB' ],
	[ 1024**4,        '1.0 TB' ],
	[ 2048 * 1024**4, '2048.0 TB' ],
);
for my $case (@readable) {
	is( Lilith::CLI::Command::DbSize::_readable_size( $case->[0] ), $case->[1],
		$case->[0] . ' bytes is ' . $case->[1] );
}

SKIP: {
	skip( 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found', 1 ) unless TestPG->bindir;

	my $pg = eval { TestPG->new };
	BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

	DBIx::Class::Migration->new(
		schema_class => 'Lilith::Schema',
		schema_args  => [ $pg->dsn, $pg->user, $pg->pass ],
	)->dbic_dh->install;

	my $lilith = Lilith->new( dsn => $pg->dsn, user => $pg->user, pass => $pg->pass );
	my $dbh    = $pg->dbh;

	{
		no warnings qw(redefine once);
		*Lilith::CLI::Command::lilith = sub { return $lilith };
	}

	# Run the command with the given options, capturing what it printed.
	my $run_cmd = sub {
		my (%opt) = @_;

		my $cmd = bless {}, 'Lilith::CLI::Command::DbSize';
		my $out = '';
		open( my $fh, '>', \$out ) or die $!;
		my $old = select($fh);
		eval { $cmd->execute( \%opt, [] ) };
		my $err = $@;
		select($old);
		close($fh);

		return ( $out, $err );
	}; ## end $run_cmd = sub

	# The db_size entry for one table.
	my $entry_for = sub {
		my ( $sizes, $name ) = @_;
		my ($entry) = grep { $_->{name} eq $name } @{ $sizes->{tables} };
		return $entry;
	};

	# Keep the server from vacuuming or analyzing behind the test's back.
	$dbh->do('alter table suricata_alerts set (autovacuum_enabled = false)');

	# A name that only works quoted, and a table off the search path.
	$dbh->do('create table "Odd Name" ( id int )');
	$dbh->do('insert into "Odd Name" values (1), (2)');
	$dbh->do('create schema elsewhere');
	$dbh->do('create table elsewhere.hidden ( id int )');

	# -----------------------------------------------------------------------
	# The method
	# -----------------------------------------------------------------------

	is( $entry_for->( $lilith->db_size, 'suricata_alerts' )->{rows}, 0, 'an empty table has 0 rows, not unknown' );

	# md5 output barely compresses, so raw is big enough to land in TOAST.
	$dbh->do(
		q{insert into suricata_alerts (instance,host,timestamp,event_id,raw)
		  select 's1', 's1.example.org', now(), 'e' || n,
		         jsonb_build_object( 'filler', ( select string_agg( md5( ( n * 1000 + m )::text ), '' )
		                                         from generate_series( 1, 200 ) m ) )
		  from generate_series( 1, 500 ) n}
	);

	my $sizes = $lilith->db_size;
	is( $sizes->{exact}, 0, 'rows are estimated by default' );

	my %listed  = map  { $_->{name} => 1 } @{ $sizes->{tables} };
	my @missing = grep { !$listed{$_} }
		qw( suricata_alerts sagan_alerts cape_alerts baphomet_alerts escalations escalation_targets auto_escalations
		receiver_apikeys dashboards shodan_cache cvedb_cache );
	is_deeply( \@missing, [], 'every Lilith table is listed' );
	ok( !$listed{hidden},   'a table off the search path is not' );
	ok( !$listed{pg_class}, 'nor are the system catalogs' );

	my $suricata = $entry_for->( $sizes, 'suricata_alerts' );
	is( $sizes->{tables}[0]{name}, 'suricata_alerts', 'the largest table is first' );
	my @totals = map { $_->{total_bytes} } @{ $sizes->{tables} };
	is_deeply( \@totals, [ sort { $b <=> $a } @totals ], 'the rest follow by size' );
	is( $suricata->{rows}, undef, 'rows are unknown with no estimate yet' );
	cmp_ok( $suricata->{table_bytes}, '>', 500 * 200 * 32 / 2, 'data size includes TOAST' );
	cmp_ok( $suricata->{index_bytes}, '>', 0,                  'index size is reported' );
	is( $suricata->{total_bytes}, $suricata->{table_bytes} + $suricata->{index_bytes}, 'total is data plus indexes' );
	cmp_ok( $sizes->{database_bytes}, '>', $suricata->{total_bytes}, 'the database is larger than its largest table' );

	my $exact = $lilith->db_size( exact => 1 );
	is( $exact->{exact}, 1, 'exact is reported' );
	is( $entry_for->( $exact, 'suricata_alerts' )->{rows}, 500, 'exact counts the rows' );
	is( $entry_for->( $exact, 'Odd Name' )->{rows},        2,   'including in a table whose name needs quoting' );

	$dbh->do('delete from suricata_alerts where id in ( select id from suricata_alerts limit 100 )');
	$dbh->do('analyze suricata_alerts');

	# A session holds its row statistics back for a while, but hands them over
	# when it disconnects. That may still take a moment to show elsewhere.
	$dbh->disconnect;
	my $analyzed;
	for ( 1 .. 50 ) {
		$analyzed = $entry_for->( $lilith->db_size, 'suricata_alerts' );
		last if $analyzed->{dead_rows} == 100;
		select( undef, undef, undef, 0.1 );
	}
	is( $analyzed->{rows},      400, 'the estimate is used once there is one' );
	is( $analyzed->{dead_rows}, 100, 'deleted rows show as dead' );

	# -----------------------------------------------------------------------
	# The command
	# -----------------------------------------------------------------------

	my ( $out, $err ) = $run_cmd->( output => 'json' );
	is( $err, '', 'json output does not die' );
	my $json = JSON->new->decode($out);
	is( $json->{exact},                                   0,   'json says the rows are estimated' );
	is( $entry_for->( $json, 'suricata_alerts' )->{rows}, 400, 'and carries them' );
	like( $out, qr/"database_bytes":[0-9]+/, 'sizes are plain numbers' );

	( $out, $err ) = $run_cmd->( output => 'json', exact => 1 );
	is( $err,                             '', '--exact does not die' );
	is( JSON->new->decode($out)->{exact}, 1,  '--exact is passed along' );

	( $out, $err ) = $run_cmd->( output => 'table' );
	is( $err, '', 'table output does not die' );
	like( $out, qr/Rows \(est\.\)/,                                'the table marks the rows as estimated' );
	like( $out, qr/suricata_alerts/,                               'lists the tables' );
	like( $out, qr/unknown/,                                       'shows a missing estimate as unknown' );
	like( $out, qr/^database size: [0-9]+(?:\.[0-9])? [kMGT]?B$/m, 'and ends with the database size' );

	( $out, $err ) = $run_cmd->( output => 'table', exact => 1 );
	unlike( $out, qr/Rows \(est\.\)|unknown/, 'no estimated or unknown rows with --exact' );

	$lilith->_escalation_dbh->disconnect;
	$pg->stop;
} ## end SKIP:

done_testing();
