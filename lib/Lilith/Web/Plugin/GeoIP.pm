package Lilith::Web::Plugin::GeoIP;

use Mojo::Base 'Mojolicious::Plugin';

=head1 NAME

Lilith::Web::Plugin::GeoIP - the part of L<Lilith::Web> for looking addresses up in the MMDB files.

=head1 DESCRIPTION

Adds the helpers below, each described where it is added. Loaded by L<Lilith::Web>,
which passes it the parsed config as a hash ref.

=cut

sub register {
	my ( $self, $app, $toml ) = @_;

	# GeoIP / MMDB lookups.  Each database type has its own config key pointing
	# at a MaxMind DB file; when a key is omitted the standard filename under the
	# platform's GeoIP directory is used if it exists.  The web UI's IP info
	# modal merges records from every database that opened.  Databases are opened
	# once at startup so lookups stay cheap.
	my $geoip_dir  = ( $^O eq 'freebsd' ) ? '/usr/local/share/GeoIP' : '/usr/share/GeoIP';
	my @geoip_defs = (
		{ key => 'geoip_ip_city',    file => 'GeoLite2-City.mmdb' },
		{ key => 'geoip_ip_country', file => 'GeoLite2-Country.mmdb' },
		{ key => 'geoip_ip_asn',     file => 'GeoLite2-ASN.mmdb' },
	);
	my @mmdbs;
	for my $def (@geoip_defs) {
		my $configured = ( defined $toml->{ $def->{key} } && !ref $toml->{ $def->{key} } );
		my $path       = $configured ? $toml->{ $def->{key} } : $geoip_dir . '/' . $def->{file};

		# A missing default is normal (the DB simply is not installed); only an
		# explicitly configured path that is absent is worth a warning.
		if ( !-e $path ) {
			warn 'Lilith::Web: configured MMDB "' . $path . '" for ' . $def->{key} . " does not exist\n"
				if $configured;
			next;
		}

		require IP::Geolocation::MMDB;
		my $db = eval { IP::Geolocation::MMDB->new( file => $path ) };
		if ($db) {
			push( @mmdbs, $db );
		} else {
			warn 'Lilith::Web: failed to open MMDB "' . $path . '"' . ( $@ ? ": $@" : "\n" );
		}
	} ## end for my $def (@geoip_defs)
	$app->helper( geoip_mmdbs => sub { \@mmdbs } );

	# Country + top subdivision (state/province) codes plus city name for an IP
	# from a single pass over the databases -- one record_for_address per DB
	# instead of one per field. Country falls back from the physical 'country' to
	# 'registered_country' / 'represented_country' so anycast and hosting IPs
	# (which often carry only a registered country, e.g. Cloudflare) still
	# resolve. City only comes from the City database (registered/represented
	# records carry no city). Results are memoized per request so repeated IPs
	# across many rows only hit the databases once. Returns
	# { country => 'US', subdivision => 'TX', city => 'Austin' } with empty
	# strings for anything unknown.
	$app->helper(
		ip_geo => sub {
			my ( $c, $ip ) = @_;
			my $empty = { country => '', subdivision => '', city => '' };
			return $empty unless defined $ip && $ip =~ /^[0-9a-fA-F:.]+$/;

			my $cache;
			if ( eval { $c->can('stash') } ) {
				$cache = $c->stash->{'_ip_geo_cache'} ||= {};
				return $cache->{$ip} if $cache->{$ip};
			}

			my $country     = '';
			my $subdivision = '';
			my $city        = '';
			for my $db (@mmdbs) {
				my $record = eval { $db->record_for_address($ip) };
				next unless ref $record eq 'HASH';
				if ( $country eq '' ) {
					for my $field (qw( country registered_country represented_country )) {
						my $cc = ref $record->{$field} eq 'HASH' ? $record->{$field}{iso_code} : undef;
						if ( defined $cc && $cc ne '' ) { $country = uc $cc; last; }
					}
				}
				if ( $subdivision eq '' ) {
					my $subs = $record->{subdivisions};
					if ( ref $subs eq 'ARRAY' && ref $subs->[0] eq 'HASH' ) {
						my $code = $subs->[0]{iso_code};
						$subdivision = uc $code if defined $code && $code ne '';
					}
				}
				if ( $city eq '' && ref $record->{city} eq 'HASH' ) {
					my $names = $record->{city}{names};
					my $name  = ref $names eq 'HASH' ? $names->{en} : undef;
					$city = $name if defined $name && $name ne '';
				}
				last if $country ne '' && $subdivision ne '' && $city ne '';
			} ## end for my $db (@mmdbs)

			my $geo = { country => $country, subdivision => $subdivision, city => $city };
			$cache->{$ip} = $geo if $cache;
			return $geo;
		}
	);

	# The rows of a countries panel, aggregated from a top-source-IPs result:
	# each address resolved through ip_country, unknowns pooled under '??',
	# sorted busiest first with ties alphabetical, capped at 15. Shared by the
	# dashboard and logs panels so the two cannot disagree on the shape.
	#
	# Args:
	#
	#   - $ips :: the top() result to aggregate -- an array ref of
	#     { value => <address>, count => ... } rows.
	#
	# Returns: the response body for a countries endpoint whose GeoIP is
	# configured: { enabled => 1, rows => [ { country, count }, ... ] }. The
	# enabled => 0 case never gets here, having no addresses to aggregate.
	#
	#     $c->countries_from_top( $ips );
	#     # { enabled => 1, rows => [ { country => 'US', count => 40 }, ... ] }
	$app->helper(
		countries_from_top => sub {
			my ( $c, $ips ) = @_;

			my %by_country;
			for my $row ( @{$ips} ) {
				my $cc = $c->ip_country( $row->{value} );
				$cc = '??' unless defined $cc && $cc ne '';
				$by_country{$cc} += $row->{count};
			}

			my @rows = map { { country => $_, count => $by_country{$_} } }
				sort { $by_country{$b} <=> $by_country{$a} || $a cmp $b } keys %by_country;
			@rows = @rows[ 0 .. 14 ] if @rows > 15;

			return { enabled => 1, rows => \@rows };
		}
	);

	# Thin wrappers kept for template/readability convenience; all share the one
	# ip_geo lookup above.
	$app->helper( ip_country     => sub { $_[0]->ip_geo( $_[1] )->{country} } );
	$app->helper( ip_subdivision => sub { $_[0]->ip_geo( $_[1] )->{subdivision} } );
	$app->helper( ip_city        => sub { $_[0]->ip_geo( $_[1] )->{city} } );

	# Regional-indicator emoji flag for a two-letter country code, e.g. 'US' ->
	# the flag. Returns '' for anything that is not two ASCII letters.
	$app->helper(
		country_flag => sub {
			my ( $c, $cc ) = @_;
			return '' unless defined $cc && $cc =~ /^[A-Za-z]{2}$/;
			return join( '', map { chr( 0x1F1E6 + ( ord( uc $_ ) - ord('A') ) ) } split( //, $cc ) );
		}
	);
} ## end sub register

1;
