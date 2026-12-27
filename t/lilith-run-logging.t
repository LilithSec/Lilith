#!perl
use 5.010;
use strict;
use warnings;
use Test::More;

use Lilith                    ();
use Lilith::CLI::Command::Run ();

# What `lilith run` logs. Log::Drek is replaced, so nothing gets to the syslog of
# the box this is run on.
my @logged;
{
	no warnings 'redefine';
	*Log::Drek::log_drek = sub {
		my ( $level, $message, $tracking_int, $ident ) = @_;
		push( @logged, { level => $level, message => $message, ident => $ident } );
		return;
	};
}

subtest 'Lilith->run logs what it can not use' => sub {
	@logged = ();
	my @warned;
	local $SIG{__WARN__} = sub { push( @warned, $_[0] ); };

	# there is no such driver, so connecting fails with out needing a database,
	# and with every instance skipped run has nothing to follow and returns
	my $lilith = Lilith->new( dsn => 'dbi:NoSuchDriver:', user => 'foo', pass => 'bar' );
	$lilith->run(
		files => {
			'no-type'  => { instance => 'no-type',  eve  => '/nonexistent/eve.json' },
			'bad-type' => { instance => 'bad-type', type => 'derp', eve => '/nonexistent/eve.json' },
			'no-eve'   => { instance => 'no-eve',   type => 'suricata' },
		},
	);

	foreach my $expected (
		qr/NoSuchDriver/,
		qr/^No type specified for no-type; skipping/,
		qr/^Type, derp, for instance bad-type is not a known type; skipping/,
		qr/^No file specified for no-eve; skipping/,
		)
	{
		my @matching = grep { $_->{message} =~ $expected } @logged;
		is( scalar(@matching),                          1,        'logged once... ' . $expected );
		is( $matching[0]{level},                        'err',    '... as err' );
		is( $matching[0]{ident},                        'lilith', '... under lilith' );
		is( scalar( grep { $_ =~ $expected } @warned ), 1,        '... and warned' );
	} ## end foreach my $expected ( qr/NoSuchDriver/, qr/^No type specified for no-type; skipping/...)
	is( scalar(@logged), 4, 'nothing else logged' );
}; ## end 'Lilith->run logs what it can not use' => sub

subtest 'the startup banner' => sub {
	@logged = ();
	my %config = (
		dsn  => 'dbi:Pg:dbname=100%m',
		user => 'foo',
		pass => 'hunter2',
		eves => { 'foo-pie' => { type => 'suricata', eve => '/nonexistent/eve.json' } },
	);
	my %ran_with;
	no warnings qw( redefine once );
	local *Lilith::CLI::Command::config = sub { return \%config; };
	local *Lilith::CLI::Command::lilith = sub { return bless( {}, 'Lilith' ); };
	local *Lilith::run                  = sub { my ( $self, %opts ) = @_; %ran_with = %opts; return; };

	my $printed = '';
	open( my $print_to, '>', \$printed ) or die $!;
	my $old_handle = select($print_to);
	Lilith::CLI::Command::Run::execute( bless( {}, 'Lilith::CLI::Command::Run' ), {}, [] );
	select($old_handle);
	close($print_to);

	is( $logged[0]{message}, 'Lilith starting...',                                      'starts with the start' );
	is( scalar( grep { $_->{level} ne 'info' || $_->{ident} ne 'lilith' } @logged ), 0, 'all info, under lilith' );
	is( scalar( grep { index( $printed, $_->{message} . "\n" ) < 0 } @logged ),      0, 'all of it printed as well' );
	ok( ( grep { $_->{message} eq 'dsn: dbi:Pg:dbname=100%m' } @logged ), 'dsn logged as it is' );
	ok( ( grep { $_->{message}  =~ /foo-pie/ } @logged ),                          'instance logged' );
	ok( !( grep { $_->{message} =~ /hunter2/ } @logged ) && $printed !~ /hunter2/, 'password not shown' );
	is_deeply( [ keys( %{ $ran_with{files} } ) ], ['foo-pie'], 'and run is called' );
	is( $ran_with{positions_file}, '/var/db/lilith/positions.json', '... with the default positions_file' );
}; ## end 'the startup banner' => sub

done_testing;
