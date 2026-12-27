use 5.006;
use strict;
use warnings;
use ExtUtils::MakeMaker;
use File::ShareDir::Install;
install_share 'share';

my %WriteMakefileArgs = (
	NAME               => 'Lilith',
	AUTHOR             => q{Zane C. Bowers-Hadley <vvelox@vvelox.net>},
	VERSION_FROM       => 'lib/Lilith.pm',
	ABSTRACT_FROM      => 'lib/Lilith.pm',
	LICENSE            => 'artistic_2',
	MIN_PERL_VERSION   => '5.010',
	INST_SCRIPT        => 'bin',
	EXE_FILES          => [ 'src_bin/lilith', 'src_bin/mojo_lilith', 'src_bin/mojo_lilith_receiver' ],
	CONFIGURE_REQUIRES => {
		'ExtUtils::MakeMaker'     => '0',
		'File::ShareDir::Install' => '0',
	},
	TEST_REQUIRES => {
		'Test::Exception' => '0',
		'Test::More'      => '0',
	},
	PREREQ_PM => {
		'App::Cmd'               => '0.331',
		'Authen::SASL'           => '0',
		'Crypt::URandom'         => '0',
		'DBI'                    => '1.643',
		'DBIx::Class'            => '0',
		'DBIx::Class::Migration' => '0',
		'DBD::Pg'                => '0',
		'File::ShareDir'         => '0',
		'Data::Dumper'           => '0',
		'Digest::MD5'            => '0',
		'Digest::SHA'            => '0',
		'HTTP::Request::Common'  => '0',
		'IO::Socket::SSL'        => '0',
		'LWP::UserAgent'         => '0',
		'Mozilla::CA'            => '0',
		'Mail::SPF'              => '0',
		'Mail::DMARC'            => '0',
		'Mail::DKIM'             => '0',
		'File::Slurp'            => '0',
		'Gzip::Faster'           => '0',
		'JSON'                   => '0',
		'JSON::Path'             => '0',
		'Log::Drek'              => '0',
		'MIME::Base64'           => '0',
		'Net::Server::Daemonize' => '0',
		'POE'                    => '0',
		'POE::Wheel::ExtendedFollowTail' => '0',
		'Role::Tiny'             => '0',
		'Sys::Hostname'          => '0',
		'Sys::Syslog'            => '0',
		'Term::ANSIColor'        => '0',
		'Text::ANSITable'        => '0.608',
		'Time::Piece::Guess'     => '0',
		'TOML::Tiny'             => '0',
		'Mojolicious'            => '9.0',
	},
	dist       => { COMPRESS => 'gzip -9f', SUFFIX => 'gz', },
	clean      => { FILES    => 'Lilith-*' },
	META_MERGE => {
		"meta-spec" => { version => 2 },
		# Optional modules. Each is loaded lazily and only powers an optional
		# feature; Lilith runs without them (the feature simply stays inactive).
		prereqs => {
			runtime => {
				suggests => {
					'Virani'                => '0',    # web: fetch flow PCAPs from remote Virani instances
					'Allani'                => '0',    # web: browse the logs an Allani store holds (/logs page)
					'IP::Geolocation::MMDB' => '0',    # web: GeoIP country/subdivision in the IP columns and modal
					'Mozilla::PublicSuffix' => '0',    # web: accurate registrable-domain reduction for whois
					'Net::IP'               => '0',    # web: IPv6 reverse-DNS lookups in the IP info modal
					'WWW::Shodan::API'      => '0',    # web: the keyed Shodan tier in the IP info modal
					'File::LibMagic'        => '0',    # cape_submit: full fileinfo.magic (falls back to file(1))
				},
			},
		},
		resources => {
			repository => {
				type => 'git',
				url  => 'git@github.com:LilithSec/Lilith.git',
				web  => 'https://github.com/LilithSec/Lilith',
			},
		},
	}
);

# Compatibility with old versions of ExtUtils::MakeMaker
unless ( eval { ExtUtils::MakeMaker->VERSION('6.64'); 1 } ) {
	my $test_requires = delete $WriteMakefileArgs{TEST_REQUIRES} || {};
	@{ $WriteMakefileArgs{PREREQ_PM} }{ keys %$test_requires } = values %$test_requires;
}

unless ( eval { ExtUtils::MakeMaker->VERSION('6.55_03'); 1 } ) {
	my $build_requires = delete $WriteMakefileArgs{BUILD_REQUIRES} || {};
	@{ $WriteMakefileArgs{PREREQ_PM} }{ keys %$build_requires } = values %$build_requires;
}

delete $WriteMakefileArgs{CONFIGURE_REQUIRES}
	unless eval { ExtUtils::MakeMaker->VERSION('6.52'); 1 };
delete $WriteMakefileArgs{MIN_PERL_VERSION}
	unless eval { ExtUtils::MakeMaker->VERSION('6.48'); 1 };
delete $WriteMakefileArgs{LICENSE}
	unless eval { ExtUtils::MakeMaker->VERSION('6.31'); 1 };

WriteMakefile(%WriteMakefileArgs);

package MY;
use File::ShareDir::Install qw(postamble);
