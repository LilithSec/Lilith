# get_short_class_snmp_list -- print the shortened classification names, one
# per line. These are the names the extend may have counts under, which it only
# does for those there were alerts of.
#
#     lilith get_short_class_snmp_list
package Lilith::CLI::Command::GetShortClassSnmpList;

use strict;
use warnings;
use parent 'Lilith::CLI::Command';

sub command_names { 'get_short_class_snmp_list' }

sub abstract { 'print the shortened class names for use with SNMP' }

# Print the shortened class names, one per line.
#
# The order is only for reading it by. The extend gives each count with its name.
#
# Args:
#
#   - $opt :: the parsed options. This command has none.
#   - $args :: array ref of leftover positional arguments. Unused.
#
# Returns: nothing meaningful. Prints the names.
sub execute {
	my ( $self, $opt, $args ) = @_;

	my $class_list = $self->lilith->get_short_class_snmp_list;

	foreach my $item ( @{$class_list} ) {
		print $item. "\n";
	}

	return;
} ## end sub execute

1;
