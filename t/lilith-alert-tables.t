#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use Lilith        ();
use Lilith::Stats ();

# @Lilith::alert_tables is what everything goes by for what is particular to each
# alert table. This checks it against the schema and %Lilith::alert_columns, and
# that nothing asking after a table that does not exist ends up adding it.

my @keys = map { $_->{key} } @Lilith::alert_tables;

# ---------------------------------------------------------------------------
# 1.  Each entry matches the schema
# ---------------------------------------------------------------------------

foreach my $alert_table (@Lilith::alert_tables) {
	my $key = $alert_table->{key};

	foreach my $field (qw( label table source time_column shodan )) {
		ok( defined( $alert_table->{$field} ), $key . ' has a ' . $field );
	}

	my $source = eval { Lilith::Schema->source( $alert_table->{source} ) };
	ok( $source, $key . ' has a schema class' ) or next;

	is( $source->name, $alert_table->{table}, $key . ' is the same table as its schema class' );

	my $time_column = $alert_table->{time_column};
	ok( $source->has_column($time_column), $key . ' has the column ' . $time_column );
	is( $source->column_info($time_column)->{data_type}, 'timestamp with time zone', '... which is a time' );

	is( $Lilith::alert_table_for{$key}, $alert_table, $key . ' can be looked up by its key' );

	my @unknown = grep { !$source->has_column($_) } @{ $Lilith::alert_columns{$key} };
	is_deeply( \@unknown, [], $key . ' has every column in %alert_columns' );
} ## end foreach my $alert_table (@Lilith::alert_tables)

is_deeply( [ sort( keys(%Lilith::alert_columns) ) ], [ sort(@keys) ], '%alert_columns is of the same tables' );

# every alert table in the schema, so that one is not added there and forgotten
is_deeply(
	[ sort( grep { /Alert$/ } Lilith::Schema->sources ) ],
	[ sort( map { $_->{source} } @Lilith::alert_tables ) ],
	'no alert table in the schema is missing'
);

# ---------------------------------------------------------------------------
# 2.  Asking after a table that does not exist
# ---------------------------------------------------------------------------

{
	my $lilith = Lilith->new( dsn => 'dbi:Pg:dbname=test' );
	my $stats  = Lilith::Stats->new( lilith => $lilith );

	# None of these should get as far as the database.
	no warnings qw( redefine );
	local *Lilith::_escalation_dbh = sub { die('got as far as the database'); };
	local *Lilith::Stats::_dbh     = sub { die('got as far as the database'); };
	use warnings qw( redefine );

	my %rule = ( match => { field => 'signature', op => 'exists' }, actions => [ { escalate_to => ['1'] } ] );
	my %call = (
		'search'                  => sub { $lilith->search( table => 'derp' ); },
		'insert_alert'            => sub { $lilith->insert_alert( type => 'derp', row => {} ); },
		'escalate'                => sub { $lilith->escalate( table => 'derp', id => 1, target_ids => [1] ); },
		'escalations_for'         => sub { $lilith->escalations_for( table => 'derp', id => 1 ); },
		'auto_escalate'           => sub { $lilith->auto_escalate( tables => ['derp'] ); },
		'auto_escalation_preview' => sub { $lilith->auto_escalation_preview( table => 'derp', rule => \%rule ); },
		'auto_escalation_create'  =>
			sub { $lilith->auto_escalation_create( name => 'derp', tables => ['derp'], rule => \%rule ); },
		'alert_ips'             => sub { $lilith->alert_ips( tables => ['derp'] ); },
		'prune'                 => sub { $lilith->prune( tables => ['derp'], days => 1 ); },
		'stats total'           => sub { $stats->total( table => 'derp' ); },
		'stats top'             => sub { $stats->top( table => 'derp', column => 'src_ip' ); },
		'stats columns'         => sub { $stats->columns('derp'); },
		'stats measures'        => sub { $stats->measures('derp'); },
		'stats shodan_coverage' => sub { $stats->shodan_coverage( table => 'derp' ); },
	);
	foreach my $name ( sort( keys(%call) ) ) {
		ok( !eval { $call{$name}->(); 1; }, $name . ' dies' );
		like( $@, qr/is not a known table type|unknown type 'derp'/, '... for not knowing the table' );
	}

	eval { $lilith->_validate_table('derp'); };
	my $valid = join( ', ', @keys );
	like( $@, qr/^"derp" is not a known table type; valid: \Q$valid\E at /, 'the error lists the ones there are' );

	is_deeply( [ sort( keys(%Lilith::alert_table_for) ) ], [ sort(@keys) ], 'none of which added it' );
}

done_testing;
