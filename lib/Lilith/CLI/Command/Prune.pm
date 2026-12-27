# prune -- delete alerts older than a number of days, so the alert tables do
# not grow forever. Meant to run daily from a timer or cron.
#
# The number of days kept comes from -d, then prune_days in the config, then
# 30. 0 is refused rather than read as "delete everything". Escalation
# history is left alone; see Lilith::prune for what counts as old per table.
#
#     lilith prune
#     lilith prune --dry-run
#     lilith prune -d 90
#     lilith prune -t suricata -t sagan
package Lilith::CLI::Command::Prune;

use strict;
use warnings;
use parent 'Lilith::CLI::Command';

sub command_names { 'prune' }

sub abstract { 'delete alerts older than a number of days' }

sub description {
	return "Delete alerts older than -d days from the alert tables. -d defaults to\n"
		. "prune_days from the config file, and that to 30. Escalation history is kept.";
}

sub opt_spec {
	my ($class) = @_;
	return (
		[ 'd=s',     'days of alerts to keep; defaults to the config prune_days, else 30' ],
		[ 't=s@',    'table to prune: suricata, sagan, cape, or baphomet; may be repeated; default all' ],
		[ 'dry-run', 'count what would be deleted without deleting it' ],
		$class->output_opt_spec,
	);
}

# Work out how many days to keep, prune, and report per table.
#
# A -d or prune_days that is not a positive integer dies instead of falling
# through to the next source, so a typo never prunes on a number nobody chose.
#
# Args:
#
#   - $opt :: the parsed options, as opt_spec above describes them.
#   - $args :: array ref of leftover positional arguments. Unused.
#
# Returns: whatever the chosen renderer returned. Prints a table of table type
# to rows deleted (or that would be, with --dry-run) and a line giving the
# cutoff. JSON output is { days, cutoff, dry_run, tables => { type => count } }.
# Dies on a bad day count, an unknown table, or an unreachable database.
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

	my $pruned = $self->lilith->prune(
		days    => $days + 0,
		tables  => $opt->{t},
		dry_run => $opt->{dry_run},
	);

	return $self->output_dispatch(
		$opt,
		json => sub {
			$self->print_json(
				{
					days    => $days + 0,
					cutoff  => $pruned->{cutoff},
					dry_run => ( $opt->{dry_run} ? 1 : 0 ),
					tables  => $pruned->{tables},
				},
				$opt->{pretty}
			);
		},
		table => sub {
			my $tb = $self->table( 'Table', ( $opt->{dry_run} ? 'Would delete' : 'Deleted' ) );
			$tb->add_rows( [ map { [ $_, $pruned->{tables}{$_} ] } sort keys %{ $pruned->{tables} } ] );
			print $tb->draw;
			print 'kept ' . $days . ' days; cutoff: ' . $pruned->{cutoff} . "\n";
			return;
		},
	);
} ## end sub execute

1;
