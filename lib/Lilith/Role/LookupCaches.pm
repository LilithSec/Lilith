package Lilith::Role::LookupCaches;

use 5.006;
use strict;
use warnings;
use JSON           qw( to_json );
use Lilith::DBUtil qw( filter_values parse_comparison );

# last, so that nothing imported above is taken for a method
use Role::Tiny;

=head1 NAME

Lilith::Role::LookupCaches - the part of L<Lilith> for what is cached from Shodan and CVEDB.

=head1 DESCRIPTION

These are methods of L<Lilith>, kept here to keep them together. This is not for
use by itself.

=head1 METHODS

=head2 shodan_cache_get

Shodan's last answer for an address, as it arrived, or undef when there is no
usable entry. Backs the web UI's IP info modal; see C<shodan_cache_ttl> in the
config.

Three things count as no entry, and all three return undef: no row at all, a
row older than the TTL, and a row from a different tier than the one now
configured -- the keyless summary and the keyed host API differ in depth, so a
row from the lesser one must not stand in for the greater.

Takes C<ip> (v4 or v6), C<source> (C<api> or C<internetdb>), and C<ttl> in
seconds. Returns the decoded response as a hash ref; an empty hash ref is a
real answer meaning Shodan has never crawled the address, which is why the
undef/empty distinction matters to the caller. Dies only if the database itself
cannot be reached.

    my $raw = $lilith->shodan_cache_get( '192.0.2.10', 'api', 86400 );

=cut

sub shodan_cache_get {
	my ( $self, $ip, $source, $ttl ) = @_;

	return undef unless defined $ip && $ip ne '';
	return undef unless defined $ttl && $ttl =~ /^[0-9]+$/ && $ttl > 0;

	my $dbh = $self->_escalation_dbh;
	my $sth = $dbh->prepare( 'select raw from shodan_cache'
			. ' where ip = ?::inet and source = ? and fetched > now() - (? || \' seconds\')::interval;' );
	$sth->execute( $ip, $source, $ttl );

	my $row = $sth->fetchrow_hashref;
	return undef unless $row;

	# jsonb comes back inflated or as text depending on how the row was
	# fetched, the same as the escalation and auto escalation columns.
	return $self->_decode_jsonb_hash( $row->{raw} );
} ## end sub shodan_cache_get

=head2 shodan_cache_put

Store Shodan's answer for an address, replacing whatever was held for it, and
prune the entries that have since expired.

The response is stored as it arrived rather than in the form the modal renders,
so that changing how it is rendered does not strand every cached row on the old
shape. The columns beside it -- ports, tags, cpes, vulns, max_cvss, hostnames,
last_update, and (schema version 17) os, org, isp, and asn -- are the queryable
projection of that response and are passed in already worked out, since the
caller has just normalized it and would only be doing the same work twice. The
version-17 four are written only where the schema has them, so this keeps
working against a database still on 15 or 16.

Takes:

- C<ip> :: the address the answer is for, v4 or v6. Required.
- C<source> :: which tier answered, C<api> or C<internetdb>. Required.
- C<raw> :: the response as a hash ref, as it arrived. An empty hash ref is
  stored as C<found = false>, which is the point -- an address Shodan has never
  crawled is the lookup most worth not repeating.
- C<info> :: the normalized form, as the web UI's C<_shodan_gather> returns it.
  Only the keys the projection columns are filled from are read: ports, tags,
  cpes, vulns, hostnames, last_update, os/org/isp/asn, callouts, the three
  fingerprint arrays, products, and port_products.
- C<ttl> :: the freshness window in seconds. Rows older than it are deleted on
  the way through, which is the whole of the cache's housekeeping.

Returns 1. Dies if the database cannot be reached or the statement fails.

    $lilith->shodan_cache_put(
        ip => '192.0.2.10', source => 'api',
        raw => $raw, info => $info, ttl => 86400,
    );

=cut

# Remove NUL bytes from every string in a decoded JSON structure, in place, and
# return it. PostgreSQL jsonb cannot store a NUL byte in a string -- encode_json
# writes it as a \u0000 escape, which the jsonb input rejects ("unsupported
# Unicode escape sequence ... \u0000 cannot be converted to text") -- and Shodan
# banners carry them, an out-of-band service's raw html or a binary protocol's
# data. The byte is meaningless as text, so it is dropped rather than replaced
# and the rest of the response still stores.
#
# Plain function, not a method. Recurses through hash and array refs, editing
# their string leaves; hash keys are left alone, being Shodan's own field names.
#
# Args:
#
#   - $data :: any decoded JSON value -- a hash ref, array ref, scalar, or
#     undef. Refs are walked; a plain scalar is returned unchanged, since a
#     scalar cannot be edited in the caller through a copy.
#
# Returns: $data, for chaining into to_json.
#
#     to_json( _strip_nul($raw) );
sub _strip_nul {
	my $data = shift;
	my $ref  = ref $data;

	if ( $ref eq 'HASH' ) {
		for my $key ( keys %{$data} ) {
			if    ( ref $data->{$key} )     { _strip_nul( $data->{$key} ); }
			elsif ( defined $data->{$key} ) { $data->{$key} =~ s/\x00//g; }
		}
	} elsif ( $ref eq 'ARRAY' ) {
		for my $element ( @{$data} ) {
			if    ( ref $element )     { _strip_nul($element); }
			elsif ( defined $element ) { $element =~ s/\x00//g; }
		}
	}

	return $data;
} ## end sub _strip_nul

sub shodan_cache_put {
	my ( $self, %opts ) = @_;

	my $ip = defined $opts{ip} ? $opts{ip} : '';
	die('shodan cache: an ip is required') if $ip eq '';

	my $raw  = ref $opts{raw} eq 'HASH'  ? $opts{raw}  : {};
	my $info = ref $opts{info} eq 'HASH' ? $opts{info} : {};

	# the parts of it that are lists, with an empty one for any not there
	my %list = map { $_ => ( ref $info->{$_} eq 'ARRAY' ? $info->{$_} : [] ) }
		qw( ports tags cpes vulns hostnames callouts html_hashes cert_fingerprints banner_hashes products port_products );

	# The worst score of the vulnerabilities that carry one, which is what a
	# "this host has something serious" read wants and cannot be got from the
	# CVE ids alone. Null when nothing scored -- the keyless tier never does.
	my $max_cvss;
	for my $vuln ( @{ $list{vulns} } ) {
		next unless ref $vuln eq 'HASH';
		my $cvss = $vuln->{cvss};
		next unless defined $cvss && $cvss =~ /^[0-9.]+$/;
		$max_cvss = $cvss if !defined($max_cvss) || $cvss > $max_cvss;
	}

	# Shodan reports its own crawl time as a naive stamp in UTC, so it is cast
	# with the zone named rather than left to whatever the server is set to.
	my $last_update = defined $info->{last_update} && $info->{last_update} ne '' ? $info->{last_update} : undef;

	my $dbh = $self->_escalation_dbh;

	# The ownership columns (os/org/isp/asn) hold the empty strings the keyless
	# tier sends as NULL, so "the tier sent nothing" reads as absent.
	my @host_values
		= map { defined $info->{$_} && !ref $info->{$_} && $info->{$_} ne '' ? $info->{$_} : undef }
		qw( os org isp asn );

	# The callout keys are stored, not the display text, so the wording can change
	# without stranding a stored value.
	my @callout_keys = map { $_->{key} }
		grep { ref eq 'HASH' && defined $_->{key} && $_->{key} ne '' } @{ $list{callouts} };
	my @cves = map { $_->{cve} } grep { ref eq 'HASH' && defined $_->{cve} } @{ $list{vulns} };

	my $sth
		= $dbh->prepare( 'insert into shodan_cache'
			. ' ( ip, source, found, fetched, last_update, ports, tags, cpes, vulns, max_cvss, hostnames,'
			. ' os, org, isp, asn, callouts, html_hashes, cert_fingerprints, banner_hashes, products,'
			. ' port_products, raw )'
			. ' values ( ?::inet, ?, ?, now(), (?::timestamp at time zone \'UTC\'), ?::integer[], ?::varchar[],'
			. ' ?::varchar[], ?::varchar[], ?, ?::varchar[],'
			. ' ?, ?, ?, ?, ?::varchar[], ?::bigint[], ?::varchar[], ?::bigint[], ?::varchar[], ?::varchar[],'
			. ' ?::jsonb )'
			. ' on conflict (ip) do update set'
			. ' source = excluded.source, found = excluded.found, fetched = excluded.fetched,'
			. ' last_update = excluded.last_update, ports = excluded.ports, tags = excluded.tags,'
			. ' cpes = excluded.cpes, vulns = excluded.vulns, max_cvss = excluded.max_cvss,'
			. ' hostnames = excluded.hostnames, os = excluded.os, org = excluded.org, isp = excluded.isp,'
			. ' asn = excluded.asn, callouts = excluded.callouts, html_hashes = excluded.html_hashes,'
			. ' cert_fingerprints = excluded.cert_fingerprints, banner_hashes = excluded.banner_hashes,'
			. ' products = excluded.products, port_products = excluded.port_products, raw = excluded.raw;' );
	$sth->execute(
		$ip,
		( defined $opts{source} ? $opts{source} : '' ),
		( keys %{$raw}          ? 1             : 0 ),
		$last_update,
		@list{qw( ports tags cpes )},
		\@cves,
		$max_cvss,
		$list{hostnames},
		@host_values,
		\@callout_keys,
		@list{qw( html_hashes cert_fingerprints banner_hashes products port_products )},

		# NUL bytes are stripped first: PostgreSQL jsonb cannot hold a NUL in a
		# string, and Shodan banners carry them -- an out-of-band service's raw
		# html, a binary protocol's data -- which would otherwise fail the insert.
		to_json( _strip_nul($raw) ),
	);

	# A row past the TTL is refetched on its next read, so keeping it buys
	# nothing; clearing them here is cheaper than a cron for a table this size.
	my $ttl = defined $opts{ttl} && $opts{ttl} =~ /^[0-9]+$/ ? $opts{ttl} : 0;
	if ( $ttl > 0 ) {
		$dbh->do( 'delete from shodan_cache where fetched < now() - (? || \' seconds\')::interval;', undef, $ttl );
	}

	return 1;
} ## end sub shodan_cache_put

=head2 shodan_cache_badges

The cached summary for a set of addresses at once, for the badges the web UI
puts on its results tables' IP cells.

One statement for the whole page rather than one per address: a page of results
can name a hundred addresses, and this runs on every render of it. Nothing is
fetched -- an address with no fresh entry is simply absent from the result, and
its cell gets no badges.

Takes C<ips> (array ref of addresses), C<source> (C<api> or C<internetdb>), and
C<ttl> in seconds. Returns a hash ref keyed by address:

    {
      '192.0.2.10' => {
        ports         => [ 22, 443 ],
        port_products => [ '443 nginx 1.18.0' ],   # what runs on each, for the
                                                   # port badge's tooltip; see
                                                   # Lilith::Shodan::port_product_map
        tags          => [ 'cloud' ],
        vulns         => 12,     # how many -- the cell badge shows a count
        vuln_ids      => [ 'CVE-2021-44228', ... ],  # which -- for the CVE-match
                                                     # check against a rule's ids
        max_cvss      => 9.8,    # undef when nothing anywhere scored them
      },
    }

C<max_cvss> is the worst score Shodan itself sent, and when it sent none --
the keyless tier never does -- the worst score the C<cvedb_cache> table holds
for the row's CVEs, which is what colors the CVE badge on an InternetDB-only
install once C<lilith cvedb_cache> has run.

Addresses with no fresh entry are absent rather than present and empty, so the
caller can tell "nothing cached" from "cached, and Shodan knows nothing". Dies
only if the database itself cannot be reached.

    my $badges = $lilith->shodan_cache_badges(
        ips => [ '192.0.2.10', '192.0.2.11' ], source => 'api', ttl => 2592000 );

=cut

sub shodan_cache_badges {
	my ( $self, %opts ) = @_;

	my $ips = ref $opts{ips} eq 'ARRAY' ? $opts{ips} : [];
	my $ttl = defined $opts{ttl} && $opts{ttl} =~ /^[0-9]+$/ ? $opts{ttl} : 0;
	return {} unless @{$ips} && $ttl > 0;

	my $dbh = $self->_escalation_dbh;

	my $sth
		= $dbh->prepare( 'select host(ip) as ip, ports, port_products, tags, '
			. $self->_shodan_max_cvss_expr
			. ' as max_cvss'
			. ', vulns, coalesce(array_length(vulns, 1), 0) as vuln_count from shodan_cache'
			. ' where ip = any(?::inet[]) and source = ? and fetched > now() - (? || \' seconds\')::interval;' );
	$sth->execute( $ips, ( defined $opts{source} ? $opts{source} : '' ), $ttl );

	my %badges;
	while ( my $row = $sth->fetchrow_hashref ) {
		$badges{ $row->{ip} } = {
			ports         => ( ref $row->{ports} eq 'ARRAY'         ? $row->{ports}         : [] ),
			port_products => ( ref $row->{port_products} eq 'ARRAY' ? $row->{port_products} : [] ),
			tags          => ( ref $row->{tags} eq 'ARRAY'          ? $row->{tags}          : [] ),
			vulns         => ( $row->{vuln_count} || 0 ),
			vuln_ids      => ( ref $row->{vulns} eq 'ARRAY' ? $row->{vulns} : [] ),
			max_cvss      => $row->{max_cvss},
		};
	} ## end while ( my $row = $sth->fetchrow_hashref )

	return \%badges;
} ## end sub shodan_cache_badges

# The SQL expression for the worst CVSS of a shodan_cache row's CVEs. The
# keyless tier stores no scores, so its rows hold a null max_cvss however bad
# their CVEs are; the worst score the cvedb_cache table holds for the row's CVEs
# stands in.
#
# One definition shared by the badges read and the shodan_*_cvss search
# filters, so a filter matches what the badge it filters on shows. The dashboard
# has its own way to the same thing in Lilith::Stats, so change both together.
#
# Returns: the expression as a string, referencing max_cvss and vulns
# unqualified -- so it is only usable where those resolve to shodan_cache.
#
#     my $expr = $self->_shodan_max_cvss_expr;
sub _shodan_max_cvss_expr {
	return 'coalesce(max_cvss, (select max(cvedb.cvss) from unnest(vulns) as vuln_id'
		. ' join cvedb_cache as cvedb on cvedb.cve = vuln_id))';
}

=head2 shodan_cache_info

The cached Shodan entries for a handful of addresses, whole: the response as it
arrived plus the row's own bookkeeping. What the event view's per-end summary
renders from -- the badges read (C<shodan_cache_badges>) carries only the
queryable projection, and this is for the one page that wants the rest (OS,
hostnames, per-CVE scores) without a network lookup.

Takes C<ips> (array ref of addresses -- an event has two ends, so this is built
for few rather than a page's hundred), C<source> (C<api> or C<internetdb>), and
C<ttl> in seconds. The same freshness rule as every other cache read: a row
from the other tier or older than the TTL is a miss.

Returns a hash ref keyed by address:

    {
      '192.0.2.10' => {
        found       => 1,      # 0 when Shodan has never crawled it
        age_seconds => 93600,  # since Lilith fetched it, for a "cached 1d ago"
        raw         => {...},  # the response as it arrived; {} when found is 0
      },
    }

Addresses with no fresh entry are absent rather than present and empty, the
same as the badges read. Dies only if the database itself cannot be reached.

    my $info = $lilith->shodan_cache_info(
        ips => [ '192.0.2.10', '192.0.2.11' ], source => 'api', ttl => 2592000 );

=cut

sub shodan_cache_info {
	my ( $self, %opts ) = @_;

	my $ips = ref $opts{ips} eq 'ARRAY' ? $opts{ips} : [];
	my $ttl = defined $opts{ttl} && $opts{ttl} =~ /^[0-9]+$/ ? $opts{ttl} : 0;
	return {} unless @{$ips} && $ttl > 0;

	my $dbh = $self->_escalation_dbh;
	my $sth
		= $dbh->prepare( 'select host(ip) as ip, found,'
			. ' extract(epoch from now() - fetched)::bigint as age_seconds, raw from shodan_cache'
			. ' where ip = any(?::inet[]) and source = ? and fetched > now() - (? || \' seconds\')::interval;' );
	$sth->execute( $ips, ( defined $opts{source} ? $opts{source} : '' ), $ttl );

	my %info;
	while ( my $row = $sth->fetchrow_hashref ) {
		# jsonb comes back inflated or as text depending on how the row was
		# fetched, the same as shodan_cache_get.
		my $raw = $self->_decode_jsonb_hash( $row->{raw} );
		$info{ $row->{ip} } = {
			found       => ( $row->{found}               ? 1                   : 0 ),
			age_seconds => ( defined $row->{age_seconds} ? $row->{age_seconds} : 0 ),
			raw         => ( ref $raw eq 'HASH'          ? $raw                : {} ),
		};
	} ## end while ( my $row = $sth->fetchrow_hashref )

	return \%info;
} ## end sub shodan_cache_info

=head2 shodan_cache_cves

Every distinct CVE id named by the C<shodan_cache> rows fetched in a window,
sorted. What C<lilith cvedb_cache> works through: a newly cached or freshly
refreshed address is what introduces ids worth checking the CVEDB cache for,
and the window is what keeps a run on a timer from rescanning every row the
table holds to find them.

Takes:

- C<go_back_seconds> :: how far back to read, against each row's C<fetched>
  time. C<0> means no bound at all, for a first pass over a cache that has
  been filling for a while. Default 360 -- twice the C<shodan_cache>
  command's own default window, so a run of this sees everything a run of
  that cached between the two, with room to spare.

Returns an array ref of ids as strings. The ids are returned as stored --
Shodan's are already canonical -- and it is the caller's business to drop
anything L<Lilith::CVEDB>'s C<is_cve_id> rejects before asking the network
about it. Dies on a non-numeric window, or if the database cannot be reached.

    my $cves = $lilith->shodan_cache_cves( go_back_seconds => 1200 );

=cut

sub shodan_cache_cves {
	my ( $self, %opts ) = @_;

	my $seconds = defined $opts{go_back_seconds} ? $opts{go_back_seconds} : 360;
	die( '"' . $seconds . '" for go_back_seconds is not numeric' ) if $seconds !~ /^[0-9]+$/;

	my $dbh  = $self->_escalation_dbh;
	my $rows = $dbh->selectall_arrayref(
		'select distinct unnest(vulns) as cve from shodan_cache'
			. ( $seconds ? ' where fetched >= now() - (? || \' seconds\')::interval' : '' )
			. ' order by cve;',
		{ Slice => {} },
		$seconds ? ($seconds) : ()
	);

	return [ grep { defined($_) && $_ ne '' } map { $_->{cve} } @{$rows} ];
} ## end sub shodan_cache_cves

=head2 shodan_cache_search

Search the C<shodan_cache> table itself: which cached hosts match a set of
filters, as rows for a results table. What the web UI's C</shodan> cache
browser renders -- every other read of the cache starts from an address and
asks what is held for it, while this one starts from what is held and asks
which addresses. C<raw> is left out; the IP info modal is where the full
entry lives.

Every filter takes a value or an array ref of values; positives within a
filter OR together, and a leading C<!> negates a value, which ANDs in.
Filters:

- C<ip> :: an address (equality), a CIDR (containment), or a C<%> pattern
  matched against the address as text.
- C<hostname> / C<tag> / C<cpe> / C<cve> :: matched against the elements of
  the row's array column, C<%> as LIKE. A row whose column is empty or NULL
  simply has no matching element, so a negation matches it.
- C<port> :: a port on the row's open-port list. Takes C<E<lt>>, C<E<lt>=>,
  C<E<gt>>, and C<E<gt>=> as well, matching a row with any port in that range.
- C<os> / C<org> / C<isp> / C<asn> :: LIKE against the column, NULL reading
  as ''. Schema version 17 columns; filtering on them against an older
  schema dies naming that.
- C<found> :: C<known> (Shodan has the host) or C<unknown> (crawled the
  address, nothing there).
- C<source> :: which tier wrote the row, C<api> or C<internetdb>.
- C<max_cvss> :: the row's worst CVSS, the same expression the badges use
  (the CVEDB cache standing in where the tier sent no scores). A number,
  optionally led by a comparison, e.g. C<E<gt>=9>. A row with no score
  anywhere fails every comparison.

And the rest:

- C<fetched_within_minutes> :: only rows fetched this recently. C<0> or
  unset means the whole table, which is the browsing default -- the cache
  prunes itself on write, so what the table holds is what there is.
- C<order_by> :: C<fetched> (default), C<ip>, C<source>, C<found>,
  C<last_update>, C<max_cvss>, C<os>, C<org>, C<isp>, or C<asn>.
- C<order_dir> :: C<ASC> or C<DESC> (default). NULLs sort last either way,
  so rows missing the ordered-by value never lead the page.
- C<limit> :: default 100.
- C<offset> :: default 0.

Returns an array ref of hash refs, one per row: C<ip> (netmask stripped),
C<source>, C<found>, C<fetched> and C<last_update> as second-precision
strings, C<ports>, C<tags>, C<cpes>, C<vulns>, C<hostnames>, and
C<port_products> (the C<'PORT product version'> strings
L<Lilith::Shodan/port_product_map> reads) as array refs, C<max_cvss>, and --
where the schema has them -- C<os>, C<org>, C<isp>, and C<asn>. Dies on a
filter value it cannot use, naming the filter, or if the database cannot be
reached.

    my $rows = $lilith->shodan_cache_search(
        tag      => ['honeypot'],
        port     => ['22'],
        max_cvss => ['>=7'],
        order_by => 'max_cvss',
    );

=cut

sub shodan_cache_search {
	my ( $self, %opts ) = @_;

	my $order_dir = defined $opts{order_dir} ? $opts{order_dir} : 'DESC';
	die( '"' . $order_dir . '" for order_dir must be either ASC or DESC' )
		unless $order_dir eq 'ASC' || $order_dir eq 'DESC';

	my $limit = defined $opts{limit} ? $opts{limit} : 100;
	die( '"' . $limit . '" for limit is not numeric' ) if $limit !~ /^[0-9]+$/;

	my $offset = defined $opts{offset} ? $opts{offset} : 0;
	die( '"' . $offset . '" for offset is not numeric' ) if $offset !~ /^[0-9]+$/;

	my $minutes = defined $opts{fetched_within_minutes} ? $opts{fetched_within_minutes} : 0;
	die( '"' . $minutes . '" for fetched_within_minutes is not numeric' ) if $minutes !~ /^[0-9]+$/;

	my $dbh = $self->_escalation_dbh;

	# The same worst-CVSS definition the badges and the shodan_*_cvss alert
	# filters use, so a row filtered or ordered by it here matches the badge
	# the results table puts on it.
	my $max_cvss_expr = $self->_shodan_max_cvss_expr;

	# order_by is concatenated into the statement, so it resolves through this
	# rather than being passed through.
	my %order_column = (
		fetched     => 'fetched',
		ip          => 'ip',
		source      => 'source',
		found       => 'found',
		last_update => 'last_update',
		max_cvss    => $max_cvss_expr,
		map { $_ => $_ } qw( os org isp asn ),
	);
	my $order_by = defined $opts{order_by} ? $opts{order_by} : 'fetched';
	die( '"' . $order_by . '" for order_by is not a sortable shodan_cache column' )
		unless $order_column{$order_by};

	my ( @where, @binds );

	# One filter into WHERE clauses: a leading '!' on a value negates it, the
	# positives OR together as one clause, and each negation ANDs in -- the
	# same composition every other multi-valued filter here has. The passed
	# code turns one value into ( $sql, @binds ) or dies naming what is wrong
	# with it.
	my $apply = sub {
		my ( $filter_name, $clause_for ) = @_;

		my ( @positive, @positive_binds, @negative, @negative_binds );
		for my $value ( filter_values( $opts{$filter_name} ) ) {
			my $negated = $value =~ s/^\!//;
			my ( $sql, @clause_binds ) = $clause_for->($value);
			if ($negated) {
				push( @negative,       'not ( ' . $sql . ' )' );
				push( @negative_binds, @clause_binds );
			} else {
				push( @positive,       $sql );
				push( @positive_binds, @clause_binds );
			}
		} ## end for my $value ( filter_values( $opts{$filter_name...}))

		if (@positive) {
			push( @where, '( ' . join( ' or ', @positive ) . ' )' );
			push( @binds, @positive_binds );
		}
		push( @where, @negative );
		push( @binds, @negative_binds );
	}; ## end $apply = sub

	# The charset check is not a security measure -- everything is bound -- it
	# is so a stray value dies naming the filter rather than as whatever the
	# inet cast makes of it.
	$apply->(
		'ip',
		sub {
			my $value = shift;
			die( '"' . $value . '" for ip is not an address, CIDR, or % pattern' )
				unless $value =~ m{\A[0-9a-fA-F:./%]+\z};
			return ( 'host(ip) like ?', $value ) if index( $value, '%' ) >= 0;
			return ( 'ip <<= ?::inet',  $value ) if index( $value, '/' ) >= 0;
			return ( 'ip = ?::inet',    $value );
		}
	);

	# The array columns all match the same way: does any element match. Written
	# as exists-over-unnest rather than = any() so a NULL column reads as "no
	# matching element" instead of poisoning a negation with SQL NULL.
	my %array_column = ( hostname => 'hostnames', tag => 'tags', cpe => 'cpes', cve => 'vulns' );
	for my $filter_name ( sort keys %array_column ) {
		$apply->(
			$filter_name,
			sub {
				return (
					'exists (select 1 from unnest('
						. $array_column{$filter_name}
						. ') as element where element like ?)',
					$_[0]
				);
			}
		);
	} ## end for my $filter_name ( sort keys %array_column)

	$apply->(
		'port',
		sub {
			my $value = shift;
			my ( $comparison, $number ) = parse_comparison($value);

			# the '!' of a negated value is already off, so this would be a second
			if ( !defined($comparison) || $comparison eq '!=' ) {
				die( '"' . $value . '" for port is not a port number, optionally led by <, <=, >, or >=' );
			}
			return ( 'exists (select 1 from unnest(ports) as port where port ' . $comparison . ' ?)', $number );
		}
	);

	$apply->(
		'max_cvss',
		sub {
			my $value = shift;
			my ( $comparison, $number ) = parse_comparison( $value, 1 );

			# as with port, a '!' here would be a second one
			if ( !defined($comparison) || $comparison eq '!=' ) {
				die( '"' . $value . '" for max_cvss is not a score, optionally led by <, <=, >, or >=' );
			}

			# a row with no score anywhere compares as SQL NULL, which must
			# read as "does not match" rather than poison the clause
			return ( 'coalesce(' . $max_cvss_expr . ' ' . $comparison . ' ?, false)', $number );
		}
	);

	my %found_sql = ( known => 'found', unknown => 'not found' );
	$apply->(
		'found',
		sub {
			my $value = shift;
			die( '"' . $value . '" for found is not known or unknown' ) unless $found_sql{$value};
			return ( $found_sql{$value} );
		}
	);

	$apply->(
		'source',
		sub {
			my $value = shift;
			die( '"' . $value . '" for source is not api or internetdb' )
				unless $value eq 'api' || $value eq 'internetdb';
			return ( 'source = ?', $value );
		}
	);

	# NULL reads as '' so a negation matches the rows the tier sent nothing for,
	# which is most of the keyless ones.
	for my $column (qw( os org isp asn )) {
		$apply->( $column, sub { return ( 'coalesce(' . $column . ', \'\') like ?', $_[0] ) } );
	}

	# The text array columns -- callout keys, certificate fingerprints, product
	# names -- match like tags and cpes above: any element like the value.
	my %text_array_column = ( callout => 'callouts', cert => 'cert_fingerprints', product => 'products' );
	for my $filter_name ( sort keys %text_array_column ) {
		my $column = $text_array_column{$filter_name};
		$apply->(
			$filter_name,
			sub {
				return ( 'exists (select 1 from unnest(' . $column . ') as element where element like ?)', $_[0] );
			}
		);
	}

	# The fingerprint hash columns are numeric, so they match on equality.
	my %hash_array_column = ( html_hash => 'html_hashes', banner_hash => 'banner_hashes' );
	for my $filter_name ( sort keys %hash_array_column ) {
		my $column = $hash_array_column{$filter_name};
		$apply->(
			$filter_name,
			sub {
				my $value = shift;
				die( '"' . $value . '" for ' . $filter_name . ' is not an integer' )
					unless $value =~ /\A-?[0-9]+\z/;
				return ( 'exists (select 1 from unnest(' . $column . ') as element where element = ?::bigint)',
					$value );
			}
		);
	} ## end for my $filter_name ( sort keys %hash_array_column)

	if ( $minutes > 0 ) {
		push( @where, 'fetched >= now() - (? || \' minutes\')::interval' );
		push( @binds, $minutes );
	}

	# NULLs last either way: a page ordered by a column most rows lack should
	# lead with the rows that have it.
	my $statement
		= 'select host(ip) as ip, source, found,'
		. ' date_trunc(\'second\', fetched)::text as fetched,'
		. ' date_trunc(\'second\', last_update)::text as last_update,'
		. ' ports, tags, cpes, vulns, hostnames, port_products, '
		. $max_cvss_expr
		. ' as max_cvss, os, org, isp, asn, callouts'
		. ' from shodan_cache'
		. ( @where ? ' where ' . join( ' and ', @where ) : '' )
		. ' order by '
		. $order_column{$order_by} . ' '
		. $order_dir
		. ' nulls last, ip'
		. ' limit '
		. $limit
		. ' offset '
		. $offset . ';';

	return $dbh->selectall_arrayref( $statement, { Slice => {} }, @binds );
} ## end sub shodan_cache_search

=head2 shodan_cache_values

The most common values of one C<shodan_cache> column, most common first. What
the C</shodan> cache browser's filter fields offer as their dropdowns, the
way the alert search page's fields offer theirs.

Takes:

- C<column> :: which filter's values are wanted, by the name
  C<shodan_cache_search> takes the filter under: C<tag>, C<port>, C<cve>,
  C<cpe>, C<hostname>, C<callout>, C<cert>, C<html_hash>, C<banner_hash>, or
  C<product> for the array columns (one count per element), or C<source>,
  C<os>, C<org>, C<isp>, or C<asn> for the scalar ones. C<os>/C<org>/C<isp>/C<asn>
  are schema version 17 columns, C<callout>/C<cert>/C<html_hash>/C<banner_hash>
  version 18 ones, and C<product> version 19, each dying naming the schema it
  needs on an older one.
- C<fetched_within_minutes> :: count only rows fetched this recently. C<0> or
  unset means the whole table, matching the search's own default, so what is
  offered describes the rows the page is showing.
- C<limit> :: default 200.

Returns an array ref of C<< { value => ..., count => ... } >> hash refs,
ordered most common first with ties by value. NULLs and empty strings are
left out; they are not values to offer. Dies on an unknown column, a
non-numeric window or limit, or if the database cannot be reached.

    my $rows = $lilith->shodan_cache_values( column => 'tag' );
    # [ { value => 'cloud', count => 41 }, { value => 'honeypot', count => 3 }, ... ]

=cut

sub shodan_cache_values {
	my ( $self, %opts ) = @_;

	my %array_column = (
		tag         => 'tags',
		port        => 'ports',
		cve         => 'vulns',
		cpe         => 'cpes',
		hostname    => 'hostnames',
		callout     => 'callouts',
		cert        => 'cert_fingerprints',
		html_hash   => 'html_hashes',
		banner_hash => 'banner_hashes',
		product     => 'products',
	);
	my %scalar_column = map { $_ => 1 } qw( source os org isp asn );

	my $column = defined $opts{column} ? $opts{column} : '';
	die( '"' . $column . '" for column is not a shodan_cache filter with values to offer' )
		unless $array_column{$column} || $scalar_column{$column};

	my $limit = defined $opts{limit} ? $opts{limit} : 200;
	die( '"' . $limit . '" for limit is not numeric' ) if $limit !~ /^[0-9]+$/;

	my $minutes = defined $opts{fetched_within_minutes} ? $opts{fetched_within_minutes} : 0;
	die( '"' . $minutes . '" for fetched_within_minutes is not numeric' ) if $minutes !~ /^[0-9]+$/;

	my $dbh = $self->_escalation_dbh;

	# An array column counts once per element, a scalar once per row; the
	# subquery gives both the same one-value-per-row shape to aggregate.
	my $value_expr = $array_column{$column} ? 'unnest(' . $array_column{$column} . ')' : $column;

	# The integer columns would fail an empty-string comparison they cannot even
	# parse, and NULL elements cannot come out of unnest, so they need no filter
	# at all.
	my $value_filter
		= $column =~ /^(?:port|html_hash|banner_hash)$/ ? '' : ' where value is not null and value <> \'\'';

	my $statement
		= 'select value, count(*) as count from'
		. ' ( select '
		. $value_expr
		. ' as value from shodan_cache'
		. ( $minutes > 0 ? ' where fetched >= now() - (? || \' minutes\')::interval' : '' )
		. ' ) as vals'
		. $value_filter
		. ' group by value order by count desc, value limit '
		. $limit . ';';

	return $dbh->selectall_arrayref( $statement, { Slice => {} }, ( $minutes > 0 ? ($minutes) : () ) );
} ## end sub shodan_cache_values

=head2 shodan_cache_stats

A one-shot summary of the C<shodan_cache> table: how much it holds, how it
breaks down, how fresh it is, and how far the enrichment columns have been
filled -- the last being what says whether a C<lilith shodan_cache> backfill
still has rows to reach after a schema upgrade.

Reads only. Every count comes from one aggregate pass over the table.

Takes:

- C<ttl> :: the freshness window in seconds. When above zero, the result
  carries how many rows were fetched within it (the rest being due a refetch on
  their next read). C<0> or unset omits the freshness count.

Returns a hash ref:

    {
      total      => 1240,
      found      => 1100,                    # Shodan had something on the address
      not_found  => 140,                     # cached "nothing known"
      by_source  => { api => 900, internetdb => 340 },
      with_vulns => 210,                      # at least one CVE
      high_cvss  => 44,                       # a scored CVE >= 9.0, by Shodan or CVEDB
      oldest     => '2026-05-01 00:00:00',    # undef on an empty table
      newest     => '2026-08-18 09:15:00',
      fresh      => 1180,                     # only when ttl > 0
      with_callouts => 1240,                  # schema 18; backfill coverage
      with_products => 1180,                  # schema 19; backfill coverage
      with_port_products => 1180,             # schema 20; backfill coverage
    }

Dies only if the database cannot be reached.

    my $stats = $lilith->shodan_cache_stats( ttl => 2592000 );
    # $stats->{with_products} vs $stats->{total} is how far the backfill has run

=cut

sub shodan_cache_stats {
	my ( $self, %opts ) = @_;

	my $ttl = defined $opts{ttl} && $opts{ttl} =~ /^[0-9]+$/ ? $opts{ttl} + 0 : 0;

	my $dbh = $self->_escalation_dbh;

	# The coverage counts (with_callouts, with_products) count rows whose column
	# is not NULL: a row written before that column was added carries NULL, so
	# the count is how far a `lilith shodan_cache` backfill has reached.
	my @select = (
		'count(*) as total',
		'count(*) filter (where found) as found',
		'count(*) filter (where not found) as not_found',
		'count(*) filter (where source = \'api\') as source_api',
		'count(*) filter (where source = \'internetdb\') as source_internetdb',
		'count(*) filter (where array_length(vulns, 1) is not null) as with_vulns',
		'count(*) filter (where ' . $self->_shodan_max_cvss_expr . ' >= 9) as high_cvss',
		'count(*) filter (where callouts is not null) as with_callouts',
		'count(*) filter (where products is not null) as with_products',
		'count(*) filter (where port_products is not null) as with_port_products',
		'date_trunc(\'second\', min(fetched))::text as oldest',
		'date_trunc(\'second\', max(fetched))::text as newest',
	);

	# The freshness count carries the only bind, so it goes last where its
	# placeholder is unambiguous.
	my @binds;
	if ( $ttl > 0 ) {
		push( @select, 'count(*) filter (where fetched > now() - (? || \' seconds\')::interval) as fresh' );
		push( @binds,  $ttl );
	}

	my $row = $dbh->selectrow_hashref( 'select ' . join( ', ', @select ) . ' from shodan_cache', undef, @binds );

	my %stats = (
		total              => $row->{total} + 0,
		found              => $row->{found} + 0,
		not_found          => $row->{not_found} + 0,
		by_source          => { api => $row->{source_api} + 0, internetdb => $row->{source_internetdb} + 0 },
		with_vulns         => $row->{with_vulns} + 0,
		high_cvss          => $row->{high_cvss} + 0,
		with_callouts      => $row->{with_callouts} + 0,
		with_products      => $row->{with_products} + 0,
		with_port_products => $row->{with_port_products} + 0,
		oldest             => $row->{oldest},
		newest             => $row->{newest},
	);
	$stats{fresh} = $row->{fresh} + 0 if $ttl > 0;

	return \%stats;
} ## end sub shodan_cache_stats

=head2 shodan_neighbors

The cache's own profile of an address, in the same shape the Shodan
neighborhood count gives from the internet, so the modal can show the two side
by side: for each of the address's ports, tags, CVEs, products, and service
fingerprints, how many OTHER cached hosts share it -- how common each is among
the hosts Lilith has actually seen -- plus the count of other cached hosts in
its org.

Where the Shodan half characterizes the org from the whole internet (and cannot
facet by tag, the key being plan-gated), this characterizes the address's own
attributes from the cache, which is free, tag-aware, and grounded in the
sensors' own traffic.

The queried address is excluded from every count, so a host is never counted as
its own neighbor. A value no other cached host shares is left out -- it is not a
neighborhood -- except the org, which is returned even at zero so the cache
block still names the org the Shodan block does.

Takes:

- C<ip> :: the address whose neighborhood is wanted, excluded from the counts.
  Required.
- C<org> :: the address's org string, or '' / unset to skip the org count.
- C<ports> :: an array ref of the address's ports.
- C<tags> :: an array ref of the address's tags.
- C<cves> :: an array ref of the address's CVEs, as either bare ids or the
  C<< { cve => ... } >> hashes normalize produces; only the ids are matched.
- C<products> :: an array ref of the address's product names.
- C<html_hashes>, C<cert_fingerprints>, C<banner_hashes> :: array refs of the
  address's service fingerprints.

Each dimension's list is the shared values most common first, capped at
C<$NEIGHBOR_LIMIT>.

Returns a hash ref:

    {
      org          => { value => 'Example Hosting LLC', count => 12 },   # or undef; count may be 0
      ports        => [ { value => 443, count => 30 }, ... ],
      tags         => [ { value => 'self-signed', count => 350 }, ... ],
      cves         => [ { value => 'CVE-2021-44228', count => 3 }, ... ],
      products     => [ { value => 'nginx', count => 18 }, ... ],
      fingerprints => [ { label => 'HTML hash', filter => 'html_hash',
                          value => 12345678, count => 6 }, ... ],
    }

The C<filter> on each fingerprint is the C</shodan> browser filter that lists
the matches. Dies only if the database cannot be reached.

    my $near = $lilith->shodan_neighbors( ip => '192.0.2.10', org => 'Example Hosting LLC',
        ports => [ 22, 443 ], tags => [ 'honeypot' ], html_hashes => [ 12345678 ] );
    # $near->{tags}[0]{count} is how many other cached hosts also carry that tag

=cut

our $NEIGHBOR_LIMIT = 8;

sub shodan_neighbors {
	my ( $self, %opts ) = @_;

	my $ip = defined $opts{ip} ? $opts{ip} : '';
	die('shodan neighbors: an ip is required') if $ip eq '';

	my $org = defined $opts{org} ? $opts{org} : '';

	my $dbh = $self->_escalation_dbh;
	my %out = ( org => undef, ports => [], tags => [], cves => [], products => [], fingerprints => [] );

	# For a set of the queried host's own values in one array column, how many
	# OTHER cached hosts share each -- the cache's answer to "how common is this
	# among the hosts we have seen". One grouped query per dimension: only the
	# values some other host also carries come back, most common first, capped.
	#
	# Args: the column to unnest, its element's SQL type for the bound array, and
	# the host's values. Returns an array ref of { value, count }.
	my $shares = sub {
		my ( $column, $type, $values ) = @_;
		return [] unless ref $values eq 'ARRAY' && @{$values};

		my $rows = $dbh->selectall_arrayref(
			'select value, count(*) as count from shodan_cache, unnest('
				. $column
				. ') as value'
				. ' where value = any(?::'
				. $type
				. '[]) and ip <> ?::inet'
				. ' group by value order by count desc, value limit '
				. $NEIGHBOR_LIMIT,
			{ Slice => {} },
			$values, $ip
		);
		return [ map { { value => $_->{value}, count => $_->{count} + 0 } } @{$rows} ];
	}; ## end $shares = sub

	# The org is returned even at zero -- unlike the others -- so the cache block
	# still names the org the Shodan block does.
	if ( $org ne '' ) {
		my ($count) = $dbh->selectrow_array( 'select count(*) from shodan_cache where org = ? and ip <> ?::inet',
			undef, $org, $ip );
		$out{org} = { value => $org, count => $count + 0 };
	}

	# The CVE list arrives as normalize's vuln hashes; only the ids are matched.
	$out{ports}    = $shares->( 'ports',    'integer', $opts{ports} );
	$out{tags}     = $shares->( 'tags',     'varchar', $opts{tags} );
	$out{products} = $shares->( 'products', 'varchar', $opts{products} );
	$out{cves}     = $shares->(
		'vulns',
		'varchar',
		[
			map  { ref $_ eq 'HASH'                        ? $_->{cve}   : $_ }
			grep { defined } @{ ref $opts{cves} eq 'ARRAY' ? $opts{cves} : [] }
		]
	);

	# Each fingerprint group carries the /shodan filter that lists its matches,
	# so the modal can link a count there.
	my @groups = (
		[ 'HTML hash',   'html_hash',   'html_hashes',       'bigint',  $opts{html_hashes} ],
		[ 'Certificate', 'cert',        'cert_fingerprints', 'varchar', $opts{cert_fingerprints} ],
		[ 'Banner hash', 'banner_hash', 'banner_hashes',     'bigint',  $opts{banner_hashes} ],
	);
	for my $group (@groups) {
		my ( $label, $filter, $column, $type, $values ) = @{$group};
		for my $share ( @{ $shares->( $column, $type, $values ) } ) {
			push(
				@{ $out{fingerprints} },
				{ label => $label, filter => $filter, value => $share->{value}, count => $share->{count} }
			);
		}
	}

	return \%out;
} ## end sub shodan_neighbors

=head2 cvedb_cache_put

Store CVEDB's answer for a CVE, replacing whatever was held for it.

The response is stored as it arrived rather than in the form the web renders,
for the same reason C<shodan_cache_put> does it that way. The columns beside
it -- cvss, epss, kev, ransomware -- are the queryable projection of that
response and are passed in already worked out.

Unlike C<shodan_cache_put> nothing is pruned on the way through: a stale row
here is still served (CVE detail only firms up), so age is never a reason to
drop one.

Takes:

- C<cve> :: the id the answer is for. Required.
- C<raw> :: the response as a hash ref, as it arrived from
  C<Lilith::CVEDB::fetch>. An empty hash ref is stored as C<found = false>,
  so an id CVEDB has nothing on is not re-asked every run.
- C<info> :: the normalized form, as C<Lilith::CVEDB::normalize> returns it.
  Only its cvss/epss/kev/ransomware are read.

Returns 1. Dies if the database cannot be reached or the statement fails.

    $lilith->cvedb_cache_put( cve => 'CVE-2021-44228', raw => $raw, info => $info );

=cut

sub cvedb_cache_put {
	my ( $self, %opts ) = @_;

	my $cve = defined $opts{cve} ? $opts{cve} : '';
	die('cvedb cache: a cve is required') if $cve eq '';

	my $raw  = ref $opts{raw} eq 'HASH'  ? $opts{raw}  : {};
	my $info = ref $opts{info} eq 'HASH' ? $opts{info} : {};

	my $cvss = ( defined $info->{cvss} && $info->{cvss} =~ /^[0-9.]+$/ ) ? $info->{cvss} + 0 : undef;
	my $epss = ( defined $info->{epss} && $info->{epss} =~ /^[0-9.]+$/ ) ? $info->{epss} + 0 : undef;

	my $dbh = $self->_escalation_dbh;
	my $sth
		= $dbh->prepare( 'insert into cvedb_cache ( cve, found, fetched, cvss, epss, kev, ransomware, raw )'
			. ' values ( ?, ?, now(), ?, ?, ?, ?, ?::jsonb )'
			. ' on conflict (cve) do update set'
			. ' found = excluded.found, fetched = excluded.fetched, cvss = excluded.cvss,'
			. ' epss = excluded.epss, kev = excluded.kev, ransomware = excluded.ransomware, raw = excluded.raw;' );
	$sth->execute(
		$cve, ( keys %{$raw} ? 1 : 0 ),
		$cvss, $epss,
		( $info->{kev}        ? 1 : 0 ),
		( $info->{ransomware} ? 1 : 0 ),

		# NUL bytes stripped for the same reason shodan_cache_put strips them:
		# jsonb cannot hold a NUL. CVE text is unlikely to carry one, but the
		# insert must not be one stray byte away from failing.
		to_json( _strip_nul($raw) ),
	);

	return 1;
} ## end sub cvedb_cache_put

=head2 cvedb_cache_annotations

The cached CVEDB summary for a set of CVE ids at once, for annotating
wherever the web UI shows them -- one statement for a whole modal or page.

Served however old the rows are: CVE detail only firms up, so a stale answer
beats an empty chip, and freshness is C<lilith cvedb_cache>'s business rather
than the reader's.

Takes C<cves> (array ref of ids). Returns a hash ref keyed by id:

    {
      'CVE-2021-44228' => {
        cvss       => 9.8,          # undef when never scored
        epss       => 0.94321,      # undef when absent
        kev        => 1,
        ransomware => 1,
        summary    => '...',        # '' when there is none
        found      => 1,            # 0 for a cached "CVEDB has nothing"
      },
    }

Ids with no row at all are absent rather than present and empty, so the
caller can tell "never asked" from "asked, nothing known". Dies only if the
database itself cannot be reached.

    my $notes = $lilith->cvedb_cache_annotations( cves => [ 'CVE-2021-44228' ] );

=cut

sub cvedb_cache_annotations {
	my ( $self, %opts ) = @_;

	my $cves = ref $opts{cves} eq 'ARRAY' ? $opts{cves} : [];
	return {} unless @{$cves};

	my $dbh = $self->_escalation_dbh;
	my $sth
		= $dbh->prepare( 'select cve, found, cvss, epss, kev, ransomware,'
			. ' coalesce(raw->>\'summary\', \'\') as summary'
			. ' from cvedb_cache where cve = any(?::varchar[]);' );
	$sth->execute($cves);

	my %annotations;
	while ( my $row = $sth->fetchrow_hashref ) {
		$annotations{ $row->{cve} } = {
			cvss       => $row->{cvss},
			epss       => $row->{epss},
			kev        => ( $row->{kev}             ? 1               : 0 ),
			ransomware => ( $row->{ransomware}      ? 1               : 0 ),
			summary    => ( defined $row->{summary} ? $row->{summary} : '' ),
			found      => ( $row->{found}           ? 1               : 0 ),
		};
	} ## end while ( my $row = $sth->fetchrow_hashref )

	return \%annotations;
} ## end sub cvedb_cache_annotations

=head2 cvedb_cache_stale

Which of a set of CVE ids are due a CVEDB lookup: the ones with no row at
all, followed by the ones whose row is older than the refresh window, oldest
first. What C<lilith cvedb_cache> uses to decide what a run fetches -- ordered
so that when a run is capped by C<--limit>, what it spends its lookups on is
what the cache knows least about.

Takes:

- C<cves> :: array ref of ids to consider.
- C<ttl> :: the refresh window in seconds. A row older than this is due;
  nothing here deletes it, since a stale row is still served until its
  replacement lands.

Returns an array ref of ids. Dies on a non-numeric C<ttl>, or if the database
cannot be reached.

    my $wanted = $lilith->cvedb_cache_stale( cves => $cves, ttl => 604800 );

=cut

sub cvedb_cache_stale {
	my ( $self, %opts ) = @_;

	my $ttl = defined $opts{ttl} ? $opts{ttl} : '';
	die( '"' . $ttl . '" for ttl is not numeric' ) if $ttl !~ /^[0-9]+$/;

	my $cves = ref $opts{cves} eq 'ARRAY' ? $opts{cves} : [];
	return [] unless @{$cves};

	my $dbh = $self->_escalation_dbh;
	my $sth = $dbh->prepare( 'select cve, extract(epoch from (now() - fetched)) as age'
			. ' from cvedb_cache where cve = any(?::varchar[]);' );
	$sth->execute($cves);

	my %age;
	while ( my $row = $sth->fetchrow_hashref ) {
		$age{ $row->{cve} } = $row->{age};
	}

	my @missing = grep { !exists $age{$_} } @{$cves};
	my @stale   = sort { $age{$b} <=> $age{$a} } grep { exists $age{$_} && $age{$_} > $ttl } @{$cves};

	return [ @missing, @stale ];
} ## end sub cvedb_cache_stale

1;
