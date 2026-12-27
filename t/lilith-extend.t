#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith                 ();
use Lilith::CLI::Command   ();
use Lilith::Schema         ();
use DBIx::Class::Migration ();
use Sys::Hostname          qw( hostname );

# Lilith->extend and what its ignore options leave out, against a real
# PostgreSQL server.
use TestPG ();

plan skip_all => 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found'
	unless TestPG->bindir;

my $pg = eval { TestPG->new };
BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

DBIx::Class::Migration->new(
	schema_class => 'Lilith::Schema',
	schema_args  => [ $pg->dsn, $pg->user, $pg->pass ],
)->dbic_dh->install;

my $dbh = $pg->dbh;

# The same alerts in both tables, as classification and sid. extend only counts
# those of the host it is run on.
my @alerts = (
	[ 'Misc Attack',                             1 ],
	[ 'Misc Attack',                             2 ],
	[ 'Generic Protocol Command Decode',         2 ],
	[ 'Denial of Service',                       3 ],
	[ 'Detection of a Denial of Service Attack', 4 ],
	[ undef,                                     undef ],
);
for my $table_and_host ( [ 'suricata_alerts', 'host' ], [ 'sagan_alerts', 'instance_host' ] ) {
	my ( $table, $host_column ) = @{$table_and_host};
	for my $alert (@alerts) {
		$dbh->do(
			'insert into '
				. $table
				. ' ( instance, timestamp, event_id, raw, '
				. $host_column
				. q{, classification, sid ) values ( 'foo-pie', now(), 'e', '{}', ?, ?, ? );},
			undef, hostname, @{$alert}
		);
	} ## end for my $alert (@alerts)
} ## end for my $table_and_host ( [ 'suricata_alerts'...])

# The config the command object builds its Lilith from, as what is in there not
# getting through is as good as extend ignoring it.
my %config;
{
	no warnings qw( redefine once );
	*Lilith::CLI::Command::config = sub { return \%config; };
	*Lilith::CLI::Command::app    = sub { return bless( {}, 'TestApp' ); };

	package TestApp;
	sub global_options { return bless( {}, 'TestApp' ); }
	sub debug          { return 0; }
}

# What extend counts with the given ignore options, as the data of it.
sub counts {
	my (%ignore) = @_;
	%config = ( dsn => $pg->dsn, user => $pg->user, pass => $pg->pass, %ignore );
	my $lilith = Lilith::CLI::Command::lilith( bless( {}, 'Lilith::CLI::Command' ) );
	my $extend = $lilith->extend;
	is( $extend->{error}, 0, 'no error' );
	return $extend->{data};
}

my $data = counts();
is( $data->{totals}{total}, 12, 'everything counted with nothing ignored' );

$data = counts( class_ignore => ['misc attack'] );
is_deeply(
	$data->{suricata_totals},
	{ total => 4, GPCD => 1, DoS => 1, DOS => 1, undefC => 1 },
	'class_ignore by full name in any case'
);
is( $data->{sagan_totals}{total},                4,     'for sagan as well' );
is( $data->{totals}{total},                      8,     'left out of the overall total' );
is( $data->{totals}{MiscAtk},                    undef, 'and the overall classes' );
is( $data->{suricata_instances}{'foo-pie'}{total}, 4,   'and the instances' );

$data = counts( class_ignore => ['DoS'] );
is( $data->{suricata_totals}{DoS}, undef, 'class_ignore by short name' );
is( $data->{suricata_totals}{DOS}, 1,     'exactly, as there is one only differing by case' );

is( counts( sid_ignore   => [ 2, '3' ] )->{totals}{total}, 6, 'sid_ignore' );
is( counts( class_ignore => [ 'Misc Attack', 'GPCD' ], sid_ignore => [3] )->{totals}{total}, 4, 'both together' );

for my $daemon ( [ 'suricata', 'sagan' ], [ 'sagan', 'suricata' ] ) {
	my ( $ignoring, $other ) = @{$daemon};
	$data = counts( $ignoring . '_class_ignore' => ['Misc Attack'], $ignoring . '_sid_ignore' => [3] );
	is( $data->{ $ignoring . '_totals' }{total}, 3, $ignoring . '_class_ignore and ' . $ignoring . '_sid_ignore' );
	is( $data->{ $other . '_totals' }{total},    6, '... leave ' . $other . ' alone' );
}

# Runs extend expecting it to fail, checking the error matches the regex and that
# it kept quiet about it on STDERR.
sub fails_with {
	my ( $lilith, $error_regex, $name ) = @_;
	my @warned;
	local $SIG{__WARN__} = sub { push( @warned, $_[0] ); };
	my $extend = $lilith->extend;
	is( $extend->{error}, 1, $name . ' is an error' );
	like( $extend->{errorString}, $error_regex, '... saying why' );
	is_deeply( \@warned, [], '... with nothing warned' );
	return;
} ## end sub fails_with

my $lilith = Lilith->new( dsn => $pg->dsn, user => $pg->user, pass => $pg->pass );
foreach my $table ( 'suricata_alerts', 'sagan_alerts' ) {
	$dbh->do( 'alter table ' . $table . ' rename to renamed;' );
	fails_with( $lilith, qr/relation "$table" does not exist/, 'a failed query of ' . $table );
	$dbh->do( 'alter table renamed rename to ' . $table . ';' );
}
is( $lilith->extend->{error}, 0, 'fine again once the tables are' );

$dbh->disconnect;
$pg->stop;

fails_with( $lilith, qr/connect_cached failure/, 'a database that is down' );

done_testing();
