# prune -- delete alerts older than a number of days, so the alert tables do
# not grow forever, then vacuum them. Meant to run daily from a timer or cron.
#
# The number of days kept comes from -d, then prune_days in the config, then
# 30. 0 is refused rather than read as "delete everything". Escalation
# history is left alone; see Lilith::prune for what counts as old per table.
#
# Whether to vacuum comes from --vacuum or --no-vacuum, then prune_vacuum in
# the config, then yes.
#
#     lilith prune
#     lilith prune --dry-run
#     lilith prune -d 90
#     lilith prune -t suricata -t sagan
#     lilith prune --no-vacuum
package Lilith::CLI::Command::Prune;

use strict;
use warnings;
use parent 'Lilith::CLI::Command';

sub command_names { 'prune' }

sub abstract { 'delete alerts older than a number of days and vacuum the tables' }

sub description {
	return
		  "Delete alerts older than -d days from the alert tables. -d defaults to\n"
		. "prune_days from the config file, and that to 30. Escalation history is kept.\n"
		. "The pruned tables are then vacuumed, unless --no-vacuum is given or\n"
		. "prune_vacuum is false in the config file.";
}

sub opt_spec {
	my ($class) = @_;
	return (
		[ 'd=s',     'days of alerts to keep; defaults to the config prune_days, else 30' ],
		[ 't=s@',    'table to prune: suricata, sagan, cape, or baphomet; may be repeated; default all' ],
		[ 'dry-run', 'count what would be deleted without deleting or vacuuming anything' ],
		[ 'vacuum!', 'vacuum the pruned tables; defaults to the config prune_vacuum, else on' ],
		$class->output_opt_spec,
	);
} ## end sub opt_spec

# Work out how many days to keep and whether to vacuum, prune, and report per
# table.
#
# A -d or prune_days that is not a positive integer dies instead of falling
# through to the next source, so a typo never prunes on a number nobody chose.
# A prune_vacuum that is not a boolean dies too, as the string "false" would
# otherwise count as true.
#
# Args:
#
#   - $opt :: the parsed options, as opt_spec above describes them.
#   - $args :: array ref of leftover positional arguments. Unused.
#
# Returns: nothing. Prints a table of table type to rows deleted (or that would
# be, with --dry-run) and, when vacuuming, how that went, then a line giving the
# cutoff. JSON output is { days, cutoff,
# dry_run, tables => { type => count }, vacuum => { type => status },
# vacuum_errors => { type => error } }, the last two as Lilith::prune returns
# them. Dies on a bad day count or prune_vacuum, an unknown table, or an
# unreachable database. Also dies when a vacuum failed, but only after printing
# the report, as the deletes went through.
sub execute {
	my ( $self, $opt, $args ) = @_;

	my $toml = $self->config;

	my ( $days, $source ) = ( 30, 'default' );
	if ( defined $opt->{d} ) {
		( $days, $source ) = ( $opt->{d}, '-d' );
	} elsif ( defined $toml->{prune_days} ) {
		( $days, $source ) = ( $toml->{prune_days}, 'prune_days' );
	}
	die( $source . ' must be a positive integer number of days, not "' . $days . "\"\n" )
		if $days !~ /^[0-9]+$/ || $days == 0;

	my $vacuum = 1;
	if ( defined $opt->{vacuum} ) {
		$vacuum = $opt->{vacuum};
	} elsif ( defined $toml->{prune_vacuum} ) {
		$vacuum = $toml->{prune_vacuum};
		die( 'prune_vacuum must be true or false, not "' . $vacuum . "\"\n" ) if $vacuum !~ /^[01]\z/;
	}

	my $pruned = $self->lilith->prune(
		days    => $days + 0,
		tables  => $opt->{t},
		dry_run => $opt->{dry_run},
		vacuum  => $vacuum,
	);

	$self->output_dispatch(
		$opt,
		json => sub {
			$self->print_json(
				{
					days          => $days + 0,
					cutoff        => $pruned->{cutoff},
					dry_run       => ( $opt->{dry_run} ? 1 : 0 ),
					tables        => $pruned->{tables},
					vacuum        => $pruned->{vacuum},
					vacuum_errors => $pruned->{vacuum_errors},
				},
				$opt->{pretty}
			);
		},
		table => sub {
			my $vacuumed = $pruned->{vacuum};
			my @columns  = ( 'Table', ( $opt->{dry_run} ? 'Would delete' : 'Deleted' ) );
			push( @columns, 'Vacuum' ) if %{$vacuumed};

			my $tb = $self->table(@columns);
			for my $table ( sort keys %{ $pruned->{tables} } ) {
				my @row = ( $table, $pruned->{tables}{$table} );
				push( @row, $vacuumed->{$table} ) if %{$vacuumed};
				$tb->add_row( \@row );
			}
			print $tb->draw;
			print 'kept ' . $days . ' days; cutoff: ' . $pruned->{cutoff} . "\n";
			if ( grep { $_ eq 'skipped' } values %{$vacuumed} ) {
				print "skipped: the database user may not vacuum those tables\n";
			}
			return;
		},
	);

	my $errors = $pruned->{vacuum_errors};
	if ( %{$errors} ) {
		die( join( '', map { 'vacuuming ' . $_ . ' failed: ' . $errors->{$_} . "\n" } sort keys %{$errors} ) );
	}

	return;
} ## end sub execute

1;
