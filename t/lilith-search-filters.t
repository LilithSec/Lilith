#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use File::Temp qw( tempfile );
use Test::Mojo;
use Lilith                       ();
use Lilith::CLI::Command::Search ();

# %Lilith::search_filters is what search(), the CLI, and the search page all go
# by. This checks that the latter two offer everything in it, and that search()
# takes comma separated values for the kinds that are to be split.

# ---------------------------------------------------------------------------
# 1.  Every filter is offered by both the CLI and the search page
# ---------------------------------------------------------------------------

{
	my ( $config_handle, $config_file ) = tempfile( SUFFIX => '.toml', UNLINK => 1 );
	print $config_handle 'dsn = "dbi:Pg:dbname=test"' . "\n";
	close($config_handle);

	local $ENV{LILITH_CONFIG} = $config_file;
	no warnings qw( redefine );
	local *Lilith::search = sub { return []; };
	use warnings qw( redefine );

	my $page = Test::Mojo->new('Lilith::Web')->get_ok('/search')->tx->res->dom;

	# execute goes by the first name of each option, 'src_ip' of 'src_ip|si=s'
	my %cli_takes = map { ( split( /[|=]/, $_->[0] ) )[0] => 1 } Lilith::CLI::Command::Search->opt_spec;

	foreach my $name ( sort( keys(%Lilith::search_filters) ) ) {

		# finding a row by its ID is what the event command and page are for
		next if $name eq 'id';

		ok( $cli_takes{$name},                                        $name . ' is an option of the search command' );
		ok( $page->at( '#search-form select[name="' . $name . '"]' ), $name . ' is a field of the search page' );
	}
}

# ---------------------------------------------------------------------------
# 2.  Values may be comma separated however they are passed
# ---------------------------------------------------------------------------

{
	my $lilith = Lilith->new( dsn => 'dbi:Pg:dbname=test' );

	my $captured_search;
	no warnings qw( redefine once );
	local *DBIx::Class::ResultSet::search = sub {
		$captured_search = $_[1];
		return bless( {}, 'Lilith::Test::EmptyResults' );
	};
	local *Lilith::Test::EmptyResults::all = sub { return; };
	use warnings qw( redefine once );

	my $search_for = sub {
		my (%filter) = @_;
		$captured_search = undef;
		$lilith->search( table => 'suricata', no_time => 1, %filter );
		return $captured_search;
	};

	my %two_values = (
		src_ip       => [ '192.0.2.1',      '192.0.2.2' ],
		src_port     => [ '22',             '80' ],
		ip           => [ '192.0.2.1',      '!192.0.2.2' ],
		port         => [ '22',             '!80' ],
		src_locality => [ 'internal',       '!external' ],
		cve          => [ 'CVE-2021-44228', '!CVE-2014-0160' ],
	);
	foreach my $name ( sort( keys(%two_values) ) ) {
		my $wanted = $search_for->( $name => $two_values{$name} );
		my $joined = join( ', ', @{ $two_values{$name} } );
		ok( scalar( keys( %{$wanted} ) ), $name . ' filters the search' );
		is_deeply( $search_for->( $name => $joined ),       $wanted, $name . ' takes a comma separated string' );
		is_deeply( $search_for->( $name => [$joined] ),     $wanted, $name . ' takes one in an array' );
		is_deeply( $search_for->( $name => [ '', undef ] ), {},      $name . ' left blank adds nothing' );
	}

	is_deeply(
		$search_for->( signature => ['ET SCAN foo, bar'] ),
		{ '-and' => [ { signature => { '=' => 'ET SCAN foo, bar' } } ] },
		'a string is not split, as it may have a comma in it'
	);

	my @given = ('!22');
	$search_for->( port => \@given );
	is_deeply( \@given, ['!22'], 'what the caller passed is left as it was' );
}

done_testing;
