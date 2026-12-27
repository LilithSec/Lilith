# db_size -- show how much space each table takes, and the database as a whole.
#
# Reads only. Row counts are PostgreSQL's own estimate, which is instant;
# --exact counts them for real, which reads every table through.
#
#     lilith db_size
#     lilith db_size --exact
#     lilith db_size --output json --pretty
package Lilith::CLI::Command::DbSize;

use strict;
use warnings;
use parent 'Lilith::CLI::Command';

sub command_names { 'db_size' }

sub abstract { 'show the size of each table and of the database' }

sub description {
	return
		  "Show the rows, dead rows, and size on disk of each table, largest first, and\n"
		. "the size of the whole database. Row counts are PostgreSQL's estimate unless\n"
		. "--exact is given. Changes nothing.";
}

sub opt_spec {
	my ($class) = @_;
	return ( [ 'exact', 'count the rows instead of using the estimate; slow on large tables' ],
		$class->output_opt_spec, );
}

# Turn a byte count into something readable, in the 1024 based units
# PostgreSQL uses. Plain function, not a method.
#
# Args:
#
#   - $bytes :: the size in bytes, as a non-negative integer.
#
# Returns: the size as a string with its unit. Whole bytes below 1 kB, one
# decimal place from there up to TB.
#
#     _readable_size(512);        # '512 B'
#     _readable_size(1610612736); # '1.5 GB'
sub _readable_size {
	my ($bytes) = @_;

	return $bytes . ' B' if $bytes < 1024;

	my @units = qw( kB MB GB TB );
	my $size  = $bytes / 1024;
	my $unit  = shift @units;

	# 1023.95 and up would be rounded to 1024.0, so it moves to the next unit.
	while ( $size >= 1023.95 && @units ) {
		$size = $size / 1024;
		$unit = shift @units;
	}

	return sprintf( '%.1f %s', $size, $unit );
} ## end sub _readable_size

# Fetch the sizes and render them.
#
# Args:
#
#   - $opt :: the parsed options, as opt_spec above describes them.
#   - $args :: array ref of leftover positional arguments. Unused.
#
# Returns: whatever the chosen renderer returned. Prints a table with a row per
# database table, sizes made readable, then a line giving the database size. A
# table with no row estimate yet shows as unknown. JSON output is what
# Lilith::db_size returns, sizes in bytes and an unknown row count as null.
# Dies if the database is unreachable or --output is not known.
sub execute {
	my ( $self, $opt, $args ) = @_;

	my $sizes = $self->lilith->db_size( exact => $opt->{exact} );

	return $self->output_dispatch(
		$opt,
		json  => sub { $self->print_json( $sizes, $opt->{pretty} ) },
		table => sub {
			my $tb = $self->table(
				'Table',
				( $sizes->{exact} ? 'Rows' : 'Rows (est.)' ),
				'Dead rows (est.)',
				'Data', 'Indexes', 'Total'
			);
			for my $table ( @{ $sizes->{tables} } ) {
				$tb->add_row(
					[
						$table->{name},
						( defined $table->{rows} ? $table->{rows} : 'unknown' ),
						$table->{dead_rows},
						_readable_size( $table->{table_bytes} ),
						_readable_size( $table->{index_bytes} ),
						_readable_size( $table->{total_bytes} ),
					]
				);
			} ## end for my $table ( @{ $sizes->{tables} } )
			print $tb->draw;
			print 'database size: ' . _readable_size( $sizes->{database_bytes} ) . "\n";
			return;
		},
	);
} ## end sub execute

1;
