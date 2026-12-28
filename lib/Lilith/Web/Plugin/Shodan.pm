package Lilith::Web::Plugin::Shodan;

use Mojo::Base 'Mojolicious::Plugin';
use Mojo::JSON     ();
use Lilith::Shodan ();
use Lilith::CVEDB  ();

=head1 NAME

Lilith::Web::Plugin::Shodan - the part of L<Lilith::Web> for Shodan enrichment and what is cached from it.

=head1 DESCRIPTION

Adds the helpers below, each described where it is added. Loaded by L<Lilith::Web>,
which passes it the parsed config as a hash ref.

=cut

sub register {
	my ( $self, $app, $toml ) = @_;

	# Shodan enrichment for the IP info modal, off unless enable_shodan is set --
	# it makes the server tell a third party which addresses are being looked at.
	#
	# The key is what picks the tier rather than a config of its own: with
	# shodan_api_key set the full host API is used (open ports with their
	# banners, TLS certificates, per-service CVEs), and without one the free
	# keyless InternetDB summary is (ports, CPEs, tags, CVE ids).
	# The answers are cached in the shodan_cache table (schema version 15) for
	# shodan_cache_ttl seconds, a month by default and 0 for no caching at all.
	# Unlike the domaininfo cache this is in the database rather than in the
	# worker, since the point is to spare the API a lookup every worker and every
	# restart would otherwise repeat. A month is long because what Shodan knows
	# about a host changes on the order of its own crawl interval, not of a shift.
	$app->helper( shodan_enable  => sub { $toml->{enable_shodan}          ? 1                       : 0 } );
	$app->helper( shodan_api_key => sub { defined $toml->{shodan_api_key} ? $toml->{shodan_api_key} : '' } );
	$app->helper(
		shodan_cache_ttl => sub {
			defined $toml->{shodan_cache_ttl} && $toml->{shodan_cache_ttl} =~ /^[0-9]+$/
				? $toml->{shodan_cache_ttl} + 0
				: 2592000;
		}
	);

	# Whether host lookups ask for every banner ever crawled rather than only
	# the current ones (see Lilith::Shodan::fetch). Normalized to 1/0 so the
	# helper hands out a plain number rather than the parser's boolean object.
	my $shodan_history = $toml->{shodan_history} ? 1 : 0;
	$app->helper( shodan_history => sub { $shodan_history } );

	# Whether the IP info modal's neighborhood panel also asks Shodan's count
	# endpoint about the wider internet -- the org's whole footprint and what
	# else shares the host's fingerprints -- rather than only the local cache.
	# Off by default: it is the one part of the panel that makes a live, paced
	# API call, so turning it on is a deliberate choice like enable_shodan is.
	# The count endpoint needs a key and costs no query credits; the local half
	# of the panel runs whether this is set or not.
	$app->helper( shodan_context => sub { $toml->{shodan_context} ? 1 : 0 } );

	# Which tier the configured key selects, and so which rows of the cache may
	# be read: the keyless summary and the keyed host API differ in depth, and a
	# row written by the lesser must not stand in for the greater. The rule lives
	# in Lilith::Shodan because the shodan_cache command has to apply the same one.
	$app->helper( shodan_source => sub { Lilith::Shodan::source( $_[0]->shodan_api_key ) } );

	# The Bootstrap class for one Shodan tag on a results table IP cell. Only the
	# tags that change what an alert means are colored; everything else Shodan
	# tags a host with is descriptive (cloud, cdn, starttls, ...) and stays grey.
	#
	# The IP info modal keeps its own copy of this map in lilith-lookup.js,
	# because it renders in the browser from JSON rather than here. The two are
	# meant to agree; change both.
	my %shodan_tag_class = (
		compromised  => 'bg-danger',
		malware      => 'bg-danger',
		c2           => 'bg-danger',
		doublepulsar => 'bg-danger',
		(
			map { $_ => 'bg-warning text-dark' }
				qw( honeypot scanner tor vpn proxy ics self-signed eol-os eol-product database )
		),
	);
	$app->helper(
		shodan_tag_class => sub {
			my ( $c, $tag ) = @_;
			return ( defined $tag && $shodan_tag_class{$tag} ) ? $shodan_tag_class{$tag} : 'bg-secondary';
		}
	);

	# A port_products list (a cache row's column or a normalized result's key)
	# as a per-port lookup, for the templates that annotate port lists with what
	# runs on each. Lilith::Shodan::port_product_map behind a helper so the
	# templates match the other shodan_* reads.
	$app->helper( shodan_port_products => sub { Lilith::Shodan::port_product_map( $_[1] ) } );

	# What the cache holds for the addresses in a page of results, as
	# { ip => { ports => [...], tags => [...], vulns => 12, max_cvss => 9.8 } },
	# for the badges on the results tables' IP cells.
	#
	# Reads the cache and nothing else. A results page can carry a hundred
	# addresses, and looking any of them up live would mean a hundred Shodan
	# calls behind a page load -- so an address with no cached entry simply gets
	# no badges, and gets them once someone opens its IP info modal. That is also
	# why this is one query for the whole page rather than one per cell.
	#
	# Args:
	#
	#   - $rows :: the result rows, as the search controller has them. Their
	#     src_ip and dest_ip are read; anything else is ignored.
	#
	# Returns: a hash ref keyed by address, holding only the addresses that had
	# a fresh entry. Empty when the feature or the cache is off, when there is
	# nothing to look up, or when the cache cannot be read -- which is logged and
	# otherwise costs only the badges.
	#
	#     my $badges = $c->shodan_badges( $results );
	#     # $badges->{'192.0.2.10'}{vulns} is 12
	$app->helper(
		shodan_badges => sub {
			my ( $c, $rows ) = @_;

			return {} unless $c->shodan_enable;
			my $ttl = $c->shodan_cache_ttl;
			return {} unless $ttl > 0;
			return {} unless ref $rows eq 'ARRAY' && @{$rows};

			# Deduped, and filtered to what may be handed to Postgres as an inet
			# -- one unparseable value would otherwise fail the whole statement
			# and cost every cell on the page its badges.
			my %seen;
			my @ips = grep { !$seen{$_}++ }
				grep { defined($_) && /^[0-9a-fA-F:.]+$/ }
				map { ( $_->{src_ip}, $_->{dest_ip} ) } @{$rows};
			return {} unless @ips;

			my $badges
				= eval { $c->lilith->shodan_cache_badges( ips => \@ips, source => $c->shodan_source, ttl => $ttl ) };
			if ($@) {
				( my $why = $@ ) =~ s/\s+\z//;
				$c->app->log->warn( 'shodan badge lookup failed: ' . $why );
				return {};
			}

			return $badges;
		}
	);

	# The rows on a page whose rule names a CVE an end's cached Shodan entry
	# lists it as vulnerable to -- an exploit thrown at a host Shodan says is
	# actually vulnerable to it, the strongest triage signal this data can
	# give, and worth more than either half shown side by side. Both ends are
	# compared: src and dest are the triggering packet's direction, not
	# attacker and victim, so which end the vulnerable host lands on is up to
	# the rule that fired.
	#
	# The comparison is done here at render time and costs no query of its own:
	# the cache side rides the vuln_ids the shodan_badges helper already fetched
	# for the page, and the rule side comes out of each row's raw -- decoded
	# only for rows where some end has cached CVEs at all, which on most pages
	# is few of them.
	#
	# Args:
	#
	#   - $table :: the table the rows are from. Only suricata rules carry CVE
	#     metadata, so anything else returns empty.
	#
	#   - $rows :: the result rows, as the search controller has them. Each
	#     row's id, src_ip, dest_ip, and raw are read. raw may be the JSON
	#     string the row was fetched with or already decoded -- the event view
	#     holds it decoded.
	#
	#   - $badges :: what the shodan_badges helper returned for these rows.
	#
	# Returns: a hash ref keyed by row id, each value a hash of the ends that
	# matched, each holding its matched ids sorted. Only rows with a match are
	# present, and only the ends that matched, so existence is the badge test
	# at both levels. Empty whenever there is nothing to compare.
	#
	#     my $matches = $c->cve_matches( 'suricata', $results, $badges );
	#     # $matches->{5012}{dest} is [ 'CVE-2021-44228' ]
	$app->helper(
		cve_matches => sub {
			my ( $c, $table, $rows, $badges ) = @_;

			return {} unless defined $table        && $table eq 'suricata';
			return {} unless ref $rows eq 'ARRAY'  && @{$rows};
			return {} unless ref $badges eq 'HASH' && keys %{$badges};

			my %matches;
			my %vuln_set;    # ip => { cve => 1 }; the badge entries are per
							 # address and shared across rows, so each set is
							 # built once however many rows name the address
			foreach my $row ( @{$rows} ) {
				next unless ref $row eq 'HASH' && defined $row->{id};

				# which ends have cached CVEs at all; raw is only worth
				# decoding when one does
				my %end_ip;
				for my $end (qw(src dest)) {
					my $ip    = $row->{ $end . '_ip' };
					my $entry = defined $ip ? $badges->{$ip} : undef;
					next
						unless ref $entry eq 'HASH' && ref $entry->{vuln_ids} eq 'ARRAY' && @{ $entry->{vuln_ids} };
					$end_ip{$end} = $ip;
					$vuln_set{$ip} ||= { map { $_ => 1 } @{ $entry->{vuln_ids} } };
				}
				next unless %end_ip;

				my $raw = $row->{raw};
				if ( defined $raw && !ref $raw ) {
					$raw = eval { Mojo::JSON::from_json($raw) };
				}
				my $rule_cves = Lilith::CVEDB::rule_cves($raw);
				next unless @{$rule_cves};

				for my $end ( keys %end_ip ) {
					my $vulnerable = $vuln_set{ $end_ip{$end} };
					my @matched    = grep { $vulnerable->{$_} } @{$rule_cves};
					$matches{ $row->{id} }{$end} = \@matched if @matched;
				}
			} ## end foreach my $row ( @{$rows} )

			return \%matches;
		}
	);
} ## end sub register

1;
