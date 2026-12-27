#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith                 ();
use Lilith::Schema         ();
use DBIx::Class::Migration ();

# How the values of a search filter combine, and negated ones against rows with
# nothing in the column. On a real PostgreSQL server, as it is how NULL compares
# there that matters.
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
my $dbh    = $pg->dbh;

# what is searched, by event_id: one with everything set, one with other values,
# one with no destination, and one with nothing but what is required
my @columns = qw( event_id src_ip src_port dest_ip dest_port classification sid );
my @alerts  = (
	[ 'full',    '192.0.2.1', 22,    '10.0.0.1', 443,   'Misc Attack', 5 ],
	[ 'other',   '192.0.2.2', 1000,  '10.0.0.2', 80,    'Spam',        6 ],
	[ 'no-dest', '192.0.2.1', 22,    undef,      undef, 'Misc Attack', 5 ],
	[ 'bare',    undef,       undef, undef,      undef, undef,         undef ],
);
for my $alert (@alerts) {
	$dbh->do(
		'insert into suricata_alerts ( instance, host, timestamp, '
			. join( ', ', @columns )
			. q{ ) values ( 'foo-pie', 'sensor1', now(), }
			. join( ', ', ('?') x @columns ) . ' );',
		undef, @{$alert}
	);
}

my @searches = (
	[ { ip            => '!192.0.2.1' },                         'other bare' ],
	[ { ip            => '!10.0.0.1' },                          'other no-dest bare' ],
	[ { ip            => [ '192.0.2.1', '!10.0.0.1' ] },         'no-dest' ],
	[ { port          => '!443' },                               'other no-dest bare' ],
	[ { port          => '!22,!80' },                            'bare' ],
	[ { dest_ip       => '!10.0.0.1' },                          'other no-dest bare' ],
	[ { class         => '!Misc Attack' },                       'other bare' ],
	[ { class         => '!Misc%' },                             'other bare' ],
	[ { class         => [ '!Misc%', '!Spam' ] },                'bare' ],
	[ { class         => 'Misc Attack' },                        'full no-dest' ],
	[ { sid           => ['!5'] },                               'other bare' ],
	[ { sid           => [ '!5', '!6' ] },                       'bare' ],
	[ { dest_port     => [ '!80', '>10' ] },                     'full' ],
	[ { sid           => [ '5', '6' ] },                         'full other no-dest' ],
	[ { sid           => '5,6' },                                'full other no-dest' ],
	[ { src_port      => [ '22,1000', '!22' ] },                 'other' ],
	[ { src_port      => '>=20,<1000' },                         'full no-dest' ],
	[ { src_port      => ['>=20,<=1000,!22'] },                  'other' ],
	[ { dest_locality => 'internal' },                           'full other' ],
	[ { dest_locality => '!internal' },                          'no-dest bare' ],
	[ { dest_locality => '!external' },                          'full other no-dest bare' ],
	[ { dest_ip       => '!10.0.0.1', class => '!Misc Attack' }, 'other bare' ],
);
for my $case (@searches) {
	my ( $filters, $expected ) = @{$case};

	my $name = join(
		', ',
		map { $_ . ' ' . ( ref( $filters->{$_} ) ? join( ' and ', @{ $filters->{$_} } ) : $filters->{$_} ) }
			sort keys %{$filters}
	);
	my $found = $lilith->search( table => 'suricata', order_by => 'id', %{$filters} );
	is( join( ' ', map { $_->{event_id} } @{$found} ), $expected, $name );
} ## end for my $case (@searches)

$dbh->disconnect;
$pg->stop;

done_testing();
