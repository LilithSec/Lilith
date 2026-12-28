#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use File::Slurp qw( write_file );
use File::Temp  qw( tempdir );
use Test::Mojo;
use TOML::Tiny                   qw( to_toml );
use Lilith                       ();
use Lilith::CLI                  ();
use Lilith::CLI::Command::Extend ();

# The CLI, the web app, and the receiver all read the config via read_config and hand
# all of it to new. This checks what read_config makes of a file, and that each of the
# three ends up with the same.

my $dir         = tempdir( CLEANUP => 1 );
my $config_file = $dir . '/lilith.toml';

$ENV{MOJO_LOG_LEVEL} = 'fatal';

# ---------------------------------------------------------------------------
# 1.  Reading it
# ---------------------------------------------------------------------------

write_file( $config_file, qq{dsn = "dbi:Pg:dbname=test"\n[eves.foo-pie]\ntype = "suricata"\n} );
my %wanted = ( dsn => 'dbi:Pg:dbname=test', eves => { 'foo-pie' => { type => 'suricata' } } );
is_deeply( Lilith->read_config($config_file), \%wanted, 'the file asked for' );
{
	local $ENV{LILITH_CONFIG} = $config_file;
	is_deeply( Lilith->read_config, \%wanted, 'LILITH_CONFIG when not given one' );

	write_file( $dir . '/other.toml', qq{dsn = "other"\n} );
	is( Lilith->read_config( $dir . '/other.toml' )->{dsn}, 'other', 'one given is used over that' );
}
{
	# where it looks with neither, rather than what is there on this machine
	local $ENV{LILITH_CONFIG};
	delete( $ENV{LILITH_CONFIG} );
	no warnings qw( redefine );
	local *Lilith::read_file = sub { return 'dsn = "' . $_[0] . '"'; };
	use warnings qw( redefine );
	my $config = eval { Lilith->read_config; };
	like(
		$config ? $config->{dsn} : $@,
		qr{^(?:Config file ")?/usr/local/etc/lilith\.toml\b},
		'the default with neither'
	);
}

# ---------------------------------------------------------------------------
# 2.  What is wrong with it is said, and the same by each of them
# ---------------------------------------------------------------------------

# the Lilith object each of them makes from the config file
my %lilith_of = (
	'the CLI' => sub {
		no warnings qw( redefine once );
		local *Lilith::CLI::global_options         = sub { return bless( {}, 'Lilith::Test::GlobalOptions' ); };
		local *Lilith::Test::GlobalOptions::config = sub { return $ENV{LILITH_CONFIG}; };
		local *Lilith::Test::GlobalOptions::debug  = sub { return undef; };
		use warnings qw( redefine once );
		return bless( { app => Lilith::CLI->new }, 'Lilith::CLI::Command::Extend' )->lilith;
	},
	'the web app'  => sub { return Test::Mojo->new('Lilith::Web')->app->lilith; },
	'the receiver' => sub { return Test::Mojo->new('Lilith::Receiver')->app->lilith; },
);

my %error_for = (
	'missing'        => [ undef,               qr/^Config file "\Q$config_file\E" does not exist$/ ],
	'empty'          => [ '',                  qr/^Config file "\Q$config_file\E" is empty$/ ],
	'not TOML'       => [ "dsn = [\n",         qr/^Error parsing config file "\Q$config_file\E"\.\.\. \S/ ],
	'with out a dsn' => [ "user = \"derp\"\n", qr/^"dsn" is not defined/ ],
);
foreach my $problem ( sort( keys(%error_for) ) ) {
	my ( $contents, $error ) = @{ $error_for{$problem} };
	unlink($config_file);
	write_file( $config_file, $contents ) if defined($contents);

	local $ENV{LILITH_CONFIG} = $config_file;
	foreach my $what ( sort( keys(%lilith_of) ) ) {
		ok( !eval { $lilith_of{$what}->(); 1; }, 'one ' . $problem . ' stops ' . $what );
		like( $@, $error, '... saying so' );
	}
} ## end foreach my $problem ( sort( keys(%error_for) ) )

unlink($config_file);
mkdir($config_file) or die($!);
ok( !eval { Lilith->read_config($config_file); 1; }, 'a directory is refused' );
like( $@, qr/does not exist/, '... saying so' );
rmdir($config_file);

# ---------------------------------------------------------------------------
# 3.  Everything new takes gets to it
# ---------------------------------------------------------------------------

my %settings = (
	dsn                        => 'dbi:Pg:dbname=test',
	user                       => 'derp',
	pass                       => 'hunter2',
	class_ignore               => ['a'],
	sid_ignore                 => [1],
	suricata_class_ignore      => ['b'],
	suricata_sid_ignore        => [2],
	sagan_class_ignore         => ['c'],
	sagan_sid_ignore           => [3],
	baphomet_event_ignore      => ['found'],
	escalation_type_namespaces => ['Foo::Bar'],
);
write_file( $config_file, to_toml( { %settings, prune_days => 30, eves => { a => { eve => '/dev/null' } } } ) );
{
	local $ENV{LILITH_CONFIG} = $config_file;
	foreach my $what ( sort( keys(%lilith_of) ) ) {
		my $lilith = $lilith_of{$what}->();
		is_deeply( { map { $_ => $lilith->{$_} } keys(%settings) }, \%settings, $what . ' has the settings' );
		ok( !exists( $lilith->{prune_days} ), '... and none that are not for it' );
	}
}

done_testing;
