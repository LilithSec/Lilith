#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use SQL::Abstract ();
use Lilith        ();

# The filters taking numbers all go by Lilith::DBUtil::parse_comparison. This runs the same
# values through each place that uses it, going by the SQL that comes out, so that
# they keep agreeing on what is taken and what it means.

my $lilith = Lilith->new( dsn => 'dbi:Pg:dbname=test' );

# what the last search asked for, as its WHERE and the values bound in it
my ( $where, @bound );

no warnings qw( redefine once );
local *DBIx::Class::ResultSet::search = sub {
	( $where, @bound ) = SQL::Abstract->new->where( $_[1] );
	return bless( {}, 'Lilith::Test::Database' );
};
local *Lilith::_escalation_dbh                    = sub { return bless( {}, 'Lilith::Test::Database' ); };
local *Lilith::Test::Database::all                = sub { return; };
local *Lilith::Test::Database::selectall_arrayref = sub {
	( undef, $where, undef, @bound ) = @_;
	return [];
};
use warnings qw( redefine once );

my %search_with = (
	alerts => sub { $lilith->search( no_time => 1, @_ ); },
	cache  => sub { $lilith->shodan_cache_search(@_); },
);

# Each place it is used. The cache search does its negating by putting a "not"
# around the clause, where the others use "!=".
my @uses = (
	{ search => 'alerts', filter => 'src_port',         table   => 'suricata' },
	{ search => 'alerts', filter => 'malscore',         table   => 'cape', decimal => 1 },
	{ search => 'alerts', filter => 'port',             table   => 'suricata' },
	{ search => 'alerts', filter => 'shodan_src_cvss',  table   => 'suricata', decimal => 1 },
	{ search => 'alerts', filter => 'shodan_dest_cvss', table   => 'suricata', decimal => 1 },
	{ search => 'cache',  filter => 'port',             negates => 'not' },
	{ search => 'cache',  filter => 'max_cvss',         negates => 'not', decimal => 1 },
);

# value => [ operator, number ]
my %good = (
	'22'      => [ '=',  '22' ],
	'<22'     => [ '<',  '22' ],
	'<=22'    => [ '<=', '22' ],
	'>22'     => [ '>',  '22' ],
	'>=22'    => [ '>=', '22' ],
	'!22'     => [ '!=', '22' ],
	' >= 22 ' => [ '>=', '22' ],
);
my %good_decimal = (
	'7.5'   => [ '=',  '7.5' ],
	'>=7.5' => [ '>=', '7.5' ],
	'!7.5'  => [ '!=', '7.5' ],
);
my @bad = ( 'derp', '-5', '=22', '<>22', '>!22', '!!22', '>=', '!', '22.', '.5', '1e3', "22\n" );

foreach my $use (@uses) {
	my $name = $use->{search} . ' ' . $use->{filter};
	my @base = $use->{table} ? ( table => $use->{table} ) : ();
	my $run  = sub {
		( $where, @bound ) = ();
		return eval { $search_with{ $use->{search} }->( @base, $use->{filter} => $_[0] ); 1; };
	};

	my %taken   = ( %good, $use->{decimal} ? %good_decimal : () );
	my @refused = ( @bad,  $use->{decimal} ? ()            : keys(%good_decimal) );

	foreach my $value ( sort( keys(%taken) ) ) {
		my ( $operator, $number ) = @{ $taken{$value} };
		my $label = $name . ' "' . $value . '"';

		ok( $run->($value), $label . ' is taken' ) or diag($@);

		my $comparison = $operator;
		if ( $operator eq '!=' && $use->{negates} ) {
			$comparison = '=';
			like( $where, qr/where not \(/, $label . ' is negated' );
		}
		like( $where, qr/ \Q$comparison\E \?/, $label . ' compares with ' . $comparison );

		# port is compared to both ends, so has it bound twice
		is_deeply( [ grep { $_ ne $number } @bound ], [], $label . ' binds nothing but the number' );
		ok( scalar(@bound), $label . ' binds the number' );
	} ## end foreach my $value ( sort( keys(%taken) ) )

	foreach my $value (@refused) {
		( my $printable = $value ) =~ s/\n/\\n/;
		ok( !$run->($value), $name . ' "' . $printable . '" is refused' );
		like( $@, qr/does not appear to be a valid item|is not a port number|is not a score/, '... saying why' );
	}
} ## end foreach my $use (@uses)

done_testing;
