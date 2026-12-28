package TestWeb;

use strict;
use warnings;
use Exporter   qw( import );
use File::Temp qw( tempfile );
use Test::Mojo ();

our @EXPORT_OK = qw( make_app );

=head1 NAME

TestWeb - makes a web app to test, from what is wanted in its config.

=head2 make_app( $toml, $class )

    my $t = make_app();
    my $t = make_app("enable_shodan = true\n");
    my $t = make_app( '', 'Lilith::Receiver' );

Takes any TOML to have in the config besides the dsn, which is of a database that
is not there, and the class of the app, by default Lilith::Web.

Returns a L<Test::Mojo> for it.

=cut

sub make_app {
	my ( $toml, $class ) = @_;

	my ( $config_handle, $config_file ) = tempfile( SUFFIX => '.toml', UNLINK => 1 );
	print $config_handle 'dsn = "dbi:Pg:dbname=test"' . "\n" . ( $toml // '' );
	close($config_handle);

	local $ENV{LILITH_CONFIG} = $config_file;
	return Test::Mojo->new( $class // 'Lilith::Web' );
} ## end sub make_app

1;
