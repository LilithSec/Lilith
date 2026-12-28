#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use Test::Mojo;
use lib 't/lib';
use TestWeb qw( make_app );

use_ok('Lilith::Web')    or BAIL_OUT('Lilith::Web failed to load');
use_ok('Lilith::Allani') or BAIL_OUT('Lilith::Allani failed to load');

# ---------------------------------------------------------------------------
# 1.  No [allani] block: feature off. Nav entry hidden, /logs still renders a
#     200 with a "not configured" notice, and the record view is a 404.
# ---------------------------------------------------------------------------

{
	my $t = make_app();

	$t->get_ok('/search')
		->status_is( 200, 'GET /search renders' )
		->element_exists_not( 'a#nav-logs', 'no Logs nav entry when Allani is not configured' );

	$t->get_ok('/logs')
		->status_is( 200, 'GET /logs renders even when not configured' )
		->element_exists( 'div.alert-danger', 'a not-configured notice is shown' )
		->element_exists_not( 'a#nav-logs', 'no Logs nav entry on /logs when not configured' );

	$t->get_ok('/logs/syslog/1')->status_is( 404, 'record view is 404 when not configured' );
}

# ---------------------------------------------------------------------------
# 2.  With [allani] configured: the reader is mocked so the test does not need
#     a live Allani database (or Allani installed).
# ---------------------------------------------------------------------------

{
	no warnings qw(redefine once);
	local *Lilith::Allani::new     = sub { return bless {}, 'Lilith::Allani' };
	local *Lilith::Allani::sources = sub {
		return [ { key => 'syslog', label => 'syslog' }, { key => 'http_all', label => 'http (interleaved)' } ];
	};
	local *Lilith::Allani::valid_source = sub { return ( $_[1] eq 'syslog' || $_[1] eq 'http_all' ) ? 1 : 0 };
	local *Lilith::Allani::filters      = sub { return [qw( host message )] };
	my %search_opts;
	local *Lilith::Allani::search = sub {
		my ( $self, %o ) = @_;
		%search_opts = %o;
		return {
			source  => $o{source},
			headers => [qw( id time host message )],
			rows    => [ { id => 1, time => '2026-07-17T00:00:00Z', host => 'db1', message => 'boom' } ],
		};
	};
	local *Lilith::Allani::row = sub {
		return { id => 1, host => 'db1', program => 'sshd', raw => '{"MESSAGE":"boom"}' };
	};
	use warnings qw(redefine once);

	my $t = make_app(qq{[allani]\ndsn = "dbi:Pg:dbname=allani"\nuser = "allani"\n});

	# nav entry + source selector + a result row that links to the record view
	$t->get_ok('/logs')
		->status_is( 200, 'GET /logs renders when configured' )
		->element_exists( 'a#nav-logs',                                 'Logs nav entry present when configured' )
		->element_exists( 'select#source-sel option[value="syslog"]',   'syslog source option present' )
		->element_exists( 'select#source-sel option[value="http_all"]', 'http_all source option present' )
		->element_exists( 'div#log-results',                            'results container present' )
		->element_exists( 'a[href="/logs/syslog/1"]',                   'result row links to the record view' )
		->element_exists( 'div.time-range select[data-role="preset"]',  'uses the reusable time-range control' )
		->element_exists( 'script[src="/js/time-range.js"]',            'loads the shared time-range script' )
		->element_exists( 'script[src="/js/token-fields.js"]',          'loads the shared token-fields script' )
		->element_exists( 'select#host-input.token-filter-field[multiple][data-column="host"]',
		'a filter is a multi-valued token field offering its occurring values' )
		->element_exists( 'select#message-input.token-filter-field[multiple]:not([data-column])',
		'the substring message filter offers no value list' );

	# an unknown source is sanitized back to syslog
	$t->get_ok('/logs?source=bogus')->status_is( 200, 'unknown source is sanitized' );
	is( $search_opts{source}, 'syslog', 'unknown source falls back to syslog' );

	# only source-valid filters are forwarded to the reader, each as the list of
	# every value submitted for it
	$t->get_ok('/logs?source=syslog&host=db1&host=db2&message=boom&vhost=nope')
		->element_exists( 'select#host-input option[value="db1"][selected]', 'a value in force round-trips' )
		->element_exists( 'select#host-input option[value="db2"][selected]', 'every value in force round-trips' );
	is_deeply( $search_opts{filters}{host},    [qw( db1 db2 )], 'host filter forwarded with every value' );
	is_deeply( $search_opts{filters}{message}, ['boom'],        'message filter forwarded' );
	ok( !exists $search_opts{filters}{vhost}, 'a filter not valid for the source is dropped' );

	# a result cell whose column can be filtered on is a click-to-filter link;
	# the free-text message column is not
	$t->get_ok('/logs?source=syslog')
		->element_exists( 'a.filter-cell[data-filter="host"][data-value="db1"]',
		'a filterable column renders click-to-filter cells' )
		->element_exists_not( 'a.filter-cell[data-filter="message"]',
		'the free-text message column has no click-to-filter cell' );

	# time-anchored view: around/window flow through to the reader, and the page
	# shows the anchor badge with a clear link instead of the minutes-back field.
	$t->get_ok('/logs?source=syslog&around=2026-07-17T00:00:00&window=30')
		->status_is( 200, 'anchored /logs renders' )
		->element_exists( 'span.badge.bg-info',                  'anchor badge shown' )
		->element_exists( 'input[name="around"][type="hidden"]', 'around carried as a hidden input' )
		->element_exists_not( 'input[name="go_back_minutes"]', 'minutes-back field hidden while anchored' );
	is( $search_opts{around},         '2026-07-17T00:00:00', 'around forwarded to the reader' );
	is( $search_opts{window_minutes}, '30',                  'window forwarded as window_minutes' );

	# an absolute range from the time control flows through to the reader
	$t->get_ok('/logs?source=syslog&start=2026-07-17+00:00&end=2026-07-17+12:00')
		->status_is( 200, 'ranged /logs renders' );
	is( $search_opts{start}, '2026-07-17 00:00', 'start forwarded to the reader' );
	is( $search_opts{end},   '2026-07-17 12:00', 'end forwarded to the reader' );

	# partial render returns just the fragment
	my $part = $t->get_ok('/logs?source=syslog&partial=1')->status_is( 200, 'partial render 200' )->tx->res->body;
	like( $part, qr/id="log-results"/, 'partial has the results container' );
	unlike( $part, qr/<html/,  'partial has no layout wrapper' );
	unlike( $part, qr/navbar/, 'partial has no navbar' );

	# the record view renders the row + its raw
	$t->get_ok('/logs/syslog/1')
		->status_is( 200, 'record view renders' )
		->content_like( qr/sshd/,    'record view shows a column value' )
		->content_like( qr/MESSAGE/, 'record view shows the raw JSON' );
}

# ---------------------------------------------------------------------------
# 3.  Event page "logs around this event" deep-links (Phase 2). These need only
#     allani_enabled (not the reader), so the event's host/src_ip drive them.
# ---------------------------------------------------------------------------

{
	no warnings qw(redefine once);
	local *Lilith::search = sub {
		return [
			{
				id        => 9,
				host      => 'web1',
				src_ip    => '203.0.113.5',
				timestamp => '2026-07-17T00:00:00',
				raw       => '{}',
			}
		];
	}; ## end *Lilith::search = sub
	use warnings qw(redefine once);

	# configured: the Logs dropdown appears with a syslog-by-host and an
	# http_all-by-client link
	{
		my $t = make_app(qq{[allani]\ndsn = "dbi:Pg:dbname=allani"\n});
		$t->get_ok('/event/suricata/9')
			->status_is( 200, 'event view renders with Allani configured' )
			->element_exists( 'button#event-logs-toggle', 'Logs dropdown present on the event view' )
			->element_exists( 'a.dropdown-item[href*="source=syslog"][href*="host=web1"]',
				'syslog-by-host deep-link present' )
			->element_exists( 'a.dropdown-item[href*="source=http_all"][href*="client_ip=203.0.113.5"]',
				'http_all-by-client deep-link present' )
			->element_exists( 'a.dropdown-item[href*="around="]', 'deep-links anchor around the event time' )
			->element_exists( 'a.dropdown-item[href*="window="]', 'deep-links carry a window' );
	}

	# The host link of a FQDN, followed to what it has /logs search for. It has to
	# be for the FQDN and the short name each as a value of its own.
	{
		my $host;
		my %search_opts;
		no warnings qw(redefine once);
		local *Lilith::search = sub {
			return [ { id => 9, host => $host, timestamp => '2026-07-17T00:00:00', raw => '{}' } ];
		};
		local *Lilith::Allani::new     = sub { return bless {}, 'Lilith::Allani' };
		local *Lilith::Allani::filters = sub { return [qw( host message )] };
		local *Lilith::Allani::search  = sub {
			my ( $self, %opts ) = @_;
			%search_opts = %opts;
			return { source => $opts{source}, headers => [], rows => [] };
		};
		use warnings qw(redefine once);

		my $t = make_app(qq{[allani]\ndsn = "dbi:Pg:dbname=allani"\n});
		for my $case (
			[ 'gate1.example.org', [qw( gate1.example.org gate1 )] ],
			[ 'gate1',             ['gate1'] ],
			[ '192.0.2.5',         ['192.0.2.5'] ],
			)
		{
			( $host, my $expected ) = @{$case};
			my $link = $t->get_ok('/event/suricata/9')->tx->res->dom->at('a.dropdown-item[href*="host="]');
			$t->get_ok( $link->{href} )->status_is(200);
			is_deeply( $search_opts{filters}{host}, $expected, 'the host link of ' . $host . ' searches for its names' );
		}
	}

	# not configured: no Logs dropdown
	{
		my $t = make_app();
		$t->get_ok('/event/suricata/9')
			->status_is( 200, 'event view renders without Allani' )
			->element_exists_not( 'button#event-logs-toggle', 'no Logs dropdown when Allani is not configured' );
	}
}

# ---------------------------------------------------------------------------
# 4.  Log dashboard (Phase 3): shell page over real sources + JSON endpoints.
# ---------------------------------------------------------------------------

{
	no warnings qw(redefine once);
	local *Lilith::Allani::new     = sub { return bless {}, 'Lilith::Allani' };
	local *Lilith::Allani::sources = sub {
		return [
			{ key => 'syslog',   label => 'syslog' },
			{ key => 'http',     label => 'http (access)' },
			{ key => 'http_all', label => 'http (interleaved)' },
		];
	};
	my ( %top_opts, %timeseries_opts, %total_opts );
	local *Lilith::Allani::columns  = sub { return [qw( program host )] };
	local *Lilith::Allani::measures = sub {
		return [ { name => 'count', label => 'Count' }, { name => 'bytes', label => 'Total bytes' } ];
	};
	local *Lilith::Allani::total    = sub { my ( $self, %opts ) = @_; %total_opts = %opts; return 1234 };
	local *Lilith::Allani::distinct = sub { return 7 };
	local *Lilith::Allani::top
		= sub { my ( $s, %o ) = @_; %top_opts = %o; return [ { value => 'sshd', count => 10 } ] };
	local *Lilith::Allani::timeseries = sub {
		my ( $s, %o ) = @_;
		%timeseries_opts = %o;
		return $o{group_by}
			? [ { bucket => '2026-07-17T00:00:00', group => 'sshd', count => 5 } ]
			: [ { bucket => '2026-07-17T00:00:00', count => 5 } ];
	};
	local *Lilith::Allani::top_ips = sub { return [ { value => '8.8.8.8', count => 3 } ] };
	use warnings qw(redefine once);

	my $t = make_app(qq{[allani]\ndsn = "dbi:Pg:dbname=allani"\n});

	# The log aggregation JSON endpoints (consumed by the configurable dashboard's
	# log widgets): top/timeseries/countries/columns/measures/stat over a source.
	$t->get_ok('/api/dashboard/top?table=http&column=vhost&measure=bytes')
		->status_is(200)
		->json_is( '/rows/0/value', 'sshd', 'top reports rows' );
	is( $top_opts{measure}, 'bytes', 'the measure param reaches the reader' );
	is( $top_opts{source},  'http',  'the reader is asked for the log source' );

	# an absolute range on a dashboard endpoint reaches the reader
	$t->get_ok('/api/dashboard/top?table=syslog&column=program&start=2026-07-18+00:00&end=2026-07-18+12:00')
		->status_is(200);
	is( $top_opts{start}, '2026-07-18 00:00', 'start reaches the reader from the dashboard API' );
	is( $top_opts{end},   '2026-07-18 12:00', 'end reaches the reader from the dashboard API' );
	$t->get_ok('/api/dashboard/timeseries?table=syslog&bucket=hour')
		->status_is(200)
		->json_is( '/rows/0/count', 5, 'timeseries reports rows' )
		->json_is( '/grouped',      0, 'ungrouped timeseries is flagged grouped=0' );
	is( $timeseries_opts{bucket}, 'hour', 'the bucket param reaches the reader' );
	$t->get_ok('/api/dashboard/timeseries?table=syslog&group_by=program&top_groups=6')
		->status_is(200)
		->json_is( '/grouped',      1,      'grouped timeseries is flagged grouped=1' )
		->json_is( '/rows/0/group', 'sshd', 'grouped rows carry the group value' );
	is( $timeseries_opts{top_groups}, 6, 'the top_groups param reaches the reader' );

	# countries endpoint: always 200 with an 'enabled' flag (0 when no MMDB is
	# configured, 1 otherwise -- GeoIP availability is environment-dependent).
	$t->get_ok('/api/dashboard/countries?table=syslog')
		->status_is( 200, 'countries endpoint renders' )
		->json_has( '/enabled', 'countries reports an enabled flag' );

	# columns/measures endpoints (drive the alert dashboard's log-widget pickers)
	$t->get_ok('/api/dashboard/columns?table=syslog')
		->status_is(200)
		->json_is( '/columns/0', 'program', 'columns endpoint returns the source dims' );
	$t->get_ok('/api/dashboard/measures?table=syslog')
		->status_is(200)
		->json_is( '/measures/1/name', 'bytes', 'measures endpoint returns the source measures' );

	# stat (text) widget endpoint for a log source
	$t->get_ok('/api/dashboard/stat?table=syslog&metric=total')
		->status_is(200)
		->json_is( '/value', 1234,         'log stat total value' )
		->json_is( '/label', 'Total rows', 'log stat total label' );
	# the filter options have a source as well, being the Shodan tier
	is( $total_opts{source}, 'syslog', 'the log source is not replaced by the Shodan one' );
	$t->get_ok('/api/dashboard/stat?table=syslog&metric=distinct&column=host')
		->status_is(200)
		->json_is( '/value', 7, 'log stat distinct value' );
	$t->get_ok('/api/dashboard/stat?table=syslog&metric=busiest&column=program')
		->status_is(200)
		->json_is( '/value', 'sshd (10)', 'log stat busiest value' );

	# the metrics only alerts have are refused rather than answered with the total
	for my $metric (qw( escalated shodan_src_coverage shodan_dest_staleness )) {
		$t->get_ok( '/api/dashboard/stat?table=syslog&metric=' . $metric )
			->status_is( 400, $metric . ' is a 400 for a log source' )
			->json_is( '/error', 'This metric is not available for logs', 'and says why' );
	}

	# the filter-field value suggestions (fetched when a field is focused)
	$t->get_ok('/api/logs/values?source=syslog&column=program')
		->status_is(200)
		->json_is( '/source',          'syslog',  'values reports the source' )
		->json_is( '/column',          'program', 'values reports the column' )
		->json_is( '/values/0/value',  'sshd',    'values lists the occurring values' )
		->json_is( '/values/0/count',  10,        'each value carries its count' );
	is( $top_opts{limit}, 200, 'the suggestion list is capped' );
}

# without [allani]: the log aggregation API is gated off (a 400 rather than
# reaching a reader that isn't configured)
{
	my $t = make_app();
	$t->get_ok('/api/dashboard/stat?table=syslog&metric=total')->status_is( 400, 'log API is 400 without Allani' );
	$t->get_ok('/api/logs/values?source=syslog&column=program')
		->status_is( 400, 'values API is 400 without Allani' );
}

done_testing();
