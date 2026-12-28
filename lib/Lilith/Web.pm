package Lilith::Web;

use Mojo::Base 'Mojolicious';
use Mojo::ByteStream ();
use Mojo::File       qw(curfile);
use Mojo::IOLoop     ();
use Mojo::Util       qw(xml_escape);
use Lilith           ();
use Scalar::Util     qw(weaken);

# When run from a checkout, share/ lives three directories up from
# lib/Lilith/Web.pm and takes priority so an installed copy of the dist
# does not shadow the local templates.
my $SHARE_DIR = curfile->dirname->dirname->dirname->child('share')->to_string;
unless ( -d $SHARE_DIR ) {
	# File::ShareDir is optional — only available once the dist is installed.
	eval {
		require File::ShareDir;
		$SHARE_DIR = File::ShareDir::dist_dir('Lilith');
	};
}
die "Cannot locate Lilith share directory\n" unless defined($SHARE_DIR) && -d $SHARE_DIR;

=head1 NAME

Lilith::Web - Mojolicious web frontend for Lilith.

=head1 SYNOPSIS

    # Start via mojo_lilith script
    mojo_lilith daemon

    # Or directly
    LILITH_CONFIG=/usr/local/etc/lilith.toml mojo_lilith daemon -l http://*:8080

=head1 DESCRIPTION

Mojolicious application providing a web UI for searching Suricata, Sagan, and
CAPE alerts stored in the Lilith PostgreSQL database.

The config file path is read from the C<LILITH_CONFIG> environment variable,
defaulting to C</usr/local/etc/lilith.toml>.

=cut

# Mojolicious calls this once per worker at boot. It reads the TOML config and
# turns it into the app: the Lilith object every controller reaches through the
# 'lilith' helper, the features under Lilith::Web::Plugin, the Allani log store
# when it is configured, the referer check when allowed_referers is set, and the
# routes.
#
# Everything expensive to build and safe to share -- database connection
# details, opened MMDB handles, the per-feature helper closures -- is built at
# boot rather than per request, so a request does no setup work. Anything a feature
# needs but has not got simply leaves that feature switched off, which is why so
# much of this is conditional rather than fatal.
#
# Args: none beyond the app object Mojolicious passes.
#
# Returns: nothing meaningful. Called for its effect on the app: helpers,
# hooks, and routes. Dies when the config file is missing, unreadable, or not
# parseable as TOML, since none of the above can be built without it.
sub startup {
	my $self = shift;

	my $toml   = Lilith->read_config;
	my $lilith = Lilith->new( %{$toml} );

	$self->helper( lilith => sub { $lilith } );

	# The alert tables a page may offer, in display order, of which the templates
	# use the key and label. The navbar's Go to Event picker, the search and
	# dashboard table selects, and the auto escalation rule scoping all render
	# from this (see partials/_table_options).
	$self->helper( alert_tables => sub { \@Lilith::alert_tables } );

	# Whether a request-supplied table name is one of the alert tables above.
	# The controllers all validate through this rather than each keeping its own
	# regex of the table names. Tolerant of undef, which is simply not valid.
	$self->helper( valid_alert_table => sub { defined( $_[1] ) && $Lilith::alert_table_for{ $_[1] } ? 1 : 0 } );

	# The columns each alert table may be ordered by, as a table => [columns]
	# hash ref, derived from %Lilith::alert_columns rather than hand-kept in the
	# search page's JavaScript -- so adding a column to a table offers it for
	# sorting without a second edit, and cannot drift from what Lilith::search
	# will actually accept.
	#
	# The table's own default sort column leads the list (the picker takes the
	# first entry as the default), followed by the row id, then the rest. raw is
	# left out: it is the whole EVE record as jsonb, which is not something to
	# sort by.
	my %order_by_columns;
	foreach my $alert_table ( keys %Lilith::alert_columns ) {
		my $default = $Lilith::alert_table_for{$alert_table}{time_column};
		$order_by_columns{$alert_table}
			= [ $default, 'id', grep { $_ ne 'raw' && $_ ne $default } @{ $Lilith::alert_columns{$alert_table} } ];
	}
	$self->helper( order_by_columns => sub { \%order_by_columns } );

	# The alert classifications offered by the search page's classification
	# pickers, as an array ref sorted case insensitively for display. Taken from
	# %Lilith::class_map rather than listed again in the template, so the picker
	# cannot drift from the classifications the rest of Lilith knows about.
	#
	# The blank key is dropped: it exists in the map only to give records with no
	# classification a short label, and is not something to pick from a list.
	my @classifications = sort { lc($a) cmp lc($b) } grep { $_ ne '' } keys %Lilith::class_map;
	$self->helper( classifications => sub { \@classifications } );

	# The fields of a hash of hashes and arrays, by dotted name, for showing one
	# whose fields are not known ahead of time. What the event view shows of an
	# event's protocol is from this.
	#
	# HTTP bodies are left out, being big, and having their own download buttons.
	#
	# Args:
	#
	#   - $data :: the hash ref to go through. Nothing is returned for any thing
	#     else.
	#   - $prefix :: what to start the names with, or '' for nothing.
	#
	# Returns: a list of array refs, sorted by name at each level. Each is the name
	# and then the values, there being more than one when it is an array. A hash in
	# an array is one value, 'key=value key=value'. Undefined ones are left out.
	#
	#     $c->flat_fields( { sni => 'a.example', ja3 => { hash => 'abc' } }, '' );
	#     # ( [ 'ja3.hash', 'abc' ], [ 'sni', 'a.example' ] )
	#
	#     $c->flat_fields( { answers => [ { rrname => 'a.example', ttl => 5 } ] }, 'dns' );
	#     # ( [ 'dns.answers', 'rrname=a.example ttl=5' ] )
	$self->helper(
		flat_fields => sub {
			my ( $c, $data, $prefix ) = @_;

			return () unless ref $data eq 'HASH';

			my @fields;
			foreach my $key ( sort grep { !/\Ahttp_(?:request|response)_body/ } keys %{$data} ) {
				my $name  = $prefix eq '' ? $key : $prefix . '.' . $key;
				my $value = $data->{$key};

				if ( ref $value eq 'HASH' ) {
					push( @fields, $c->flat_fields( $value, $name ) );
					next;
				}

				my @values;
				foreach my $item ( ref $value eq 'ARRAY' ? @{$value} : $value ) {
					next unless defined $item;
					if ( ref $item eq 'HASH' ) {
						my @pairs = map { shift( @{$_} ) . '=' . join( ',', @{$_} ) } $c->flat_fields( $item, '' );
						push( @values, join( ' ', @pairs ) );
					} else {
						push( @values, ref $item eq 'ARRAY' ? join( ', ', map { $_ // '' } @{$item} ) : $item );
					}
				}
				push( @fields, [ $name, @values ] ) if @values;
			} ## end foreach my $key ( sort grep { !/\Ahttp_(?:request|response)_body/...})

			return @fields;
		}
	);

	# The active filter chips shown above a page's results: one chip per filter
	# value the current request carries, each holding the URL that drops just
	# that value, plus the URL that drops the lot. Lets a page say what it is
	# filtering on without the reader having to open a collapsed panel and read
	# thirty inputs.
	#
	# The URLs are built from the request rather than by JavaScript, so a chip
	# is an ordinary link: it works with the back button, it opens in a new tab,
	# and it still works with JavaScript off.
	#
	# Args:
	#
	#   - $filter_fields :: Array ref of the filters the page offers, in the
	#     order their chips should appear. Each is a hash ref:
	#       - name :: the query parameter, e.g. 'src_ip'. Required.
	#       - label :: what to call it on the chip, e.g. 'Src IP'. Required.
	#       - values :: array ref of the values actually in force, for a filter
	#         the query string does not spell out -- a default the controller
	#         applies on its own. Optional; without it every_param is used.
	#     Other keys are ignored, so a page can pass the same list it builds its
	#     form from.
	#
	#   - $forced :: Hash ref of parameters to set on every URL built here, for
	#     a page whose controller would otherwise put its default straight back.
	#     Optional.
	#
	# Returns: a hash ref
	#
	#     {
	#       chips => [
	#         { label => 'Src IP', value => '1.2.3.4', url => <Mojo::URL> },
	#         ...
	#       ],
	#       clear_url => <Mojo::URL>,
	#     }
	#
	# One chip per value, so a filter holding three values gets three chips and
	# removing one leaves the other two. chips is empty when nothing is filtered,
	# which is the caller's cue to render no row at all. Every URL drops offset
	# and partial: the page someone was on will not line up with a differently
	# sized result set, and a chip must never link to a bare results fragment.
	#
	#     my $active = $c->filter_chips( [ { name => 'src_ip', label => 'Src IP' } ] );
	#     # on /search?table=sagan&src_ip=1.2.3.4&offset=100 that gives one chip
	#     # labelled 'Src IP' for '1.2.3.4', whose url is /search?table=sagan
	#
	# And with a controller-applied default to account for -- the search page
	# excludes one classification unless told a search was submitted, so it
	# names the values in force and forces search=1 onto the URLs, without
	# which dropping that chip would put the default straight back:
	#
	#     my $active = $c->filter_chips(
	#         [ { name => 'class_not', label => 'Not class', values => \@class_not } ],
	#         { search => 1 },
	#     );
	$self->helper(
		filter_chips => sub {
			my ( $c, $filter_fields, $forced ) = @_;

			my %base = ( %{ $forced // {} }, offset => undef, partial => undef );

			my @chips;
			foreach my $filter_field ( @{$filter_fields} ) {
				my $name = $filter_field->{name};
				my @values
					= $filter_field->{values}
					? @{ $filter_field->{values} }
					: @{ $c->every_param($name) };
				@values = grep { defined($_) && $_ ne '' } @values;

				foreach my $index ( 0 .. $#values ) {
					my @kept = @values;
					splice( @kept, $index, 1 );
					push(
						@chips,
						{
							label => $filter_field->{label},
							value => $values[$index],

							# an empty list clears the parameter outright
							url => $c->url_with->query( { %base, $name => \@kept } ),
						}
					);
				} ## end foreach my $index ( 0 .. $#values )
			} ## end foreach my $filter_field ( @{$filter_fields} )

			return {
				chips     => \@chips,
				clear_url => $c->url_with->query( { %base, map { $_->{name} => undef } @{$filter_fields} } ),
			};
		}
	);

	# Do something that blocks in a subprocess, so the server can get on with other
	# requests meanwhile, and then answer this one with what came of it.
	#
	# Nothing is sent while waiting, and Mojolicious closes a connection that is
	# idle for its inactivity timeout, 30 seconds by default. So that is off till
	# there is something to send, the work being left to its own timeouts. It is
	# then put back, so that a client that stops reading is still dropped.
	#
	# With that off, a request that is never answered would be left waiting for good.
	# So if $done or $failed dies, it is logged and answered with a 500.
	#
	# Args:
	#
	#   - $work :: code ref for what to do, run in the subprocess. What it returns
	#     has to be something JSON can hold. Dies if it can not do it. A database
	#     handle from outside of it is not to be used in it.
	#   - $done :: code ref to render the answer, run in the parent. Called with what
	#     $work returned.
	#   - $failed :: code ref to render the error, run in the parent if $work died or
	#     the subprocess did not finish. Called with why as a string, less any
	#     trailing whitespace.
	#
	# Returns: nothing, right away.
	#
	#     return $self->in_subprocess(
	#         sub { return $client->get_sets; },
	#         sub { return $self->render( json => $_[0] ); },
	#         sub { return $self->render_error( 'set lookup failed: ' . $_[0], 502 ); },
	#     );
	$self->helper(
		in_subprocess => sub {
			my ( $c, $work, $done, $failed ) = @_;

			$c->render_later;

			# there is none when run under something other than its own server
			my $stream = Mojo::IOLoop->stream( $c->tx->connection // '' );
			if ($stream) {
				my $timeout = $stream->timeout;
				$stream->timeout(0);
				weaken($stream);
				$c->tx->once( resume => sub { $stream->timeout($timeout) if $stream; } );
			}

			Mojo::IOLoop->subprocess(
				sub {
					my @results = eval { $work->(); };
					return ( $@, @results );
				},
				sub {
					my ( $subprocess, $crash, $error, @results ) = @_;

					# all Mojo has for one that was killed is that there was no JSON to read
					$error = 'subprocess failed: ' . $crash if $crash;

					# kept till now, as any temp file it uses is removed along with it
					undef $work;

					my $answered = eval {
						if ($error) {
							$error =~ s/\s+\z//;
							$failed->($error);
						} else {
							$done->(@results);
						}
						1;
					};

					# there is no transaction left if the client has gone away
					return if $answered || !$c->tx;

					$c->app->log->error( 'answering ' . $c->req->url->path . ' failed: ' . $@ );
					$c->render_error( 'could not show the result, see the log for why', 500 );
					return;
				}
			);
			return;
		}
	);

	# Render an error message as { error => ... } JSON with the given status
	# (default 400), first stripping the trailing whitespace a die message
	# carries. The one place the error-response shape lives; every controller
	# error path renders through this rather than hand-rolling the trim.
	$self->helper(
		render_error => sub {
			my ( $controller, $error, $status ) = @_;

			( my $why = defined($error) ? $error : '' ) =~ s/\s+\z//;
			return $controller->render( json => { error => $why }, status => ( $status // 400 ) );
		}
	);

	# Render whatever $code->(@code_args) returns as JSON, turning a die (bad
	# column/source, unreachable database, ...) into a 400 with the message.
	# Shared by the JSON APIs.
	$self->helper(
		render_json_or_400 => sub {
			my ( $controller, $code, @code_args ) = @_;

			my $data = eval { $code->(@code_args) };
			return $controller->render_error($@) if $@;
			return $controller->render( json => $data );
		}
	);

	# Render $info as JSON, or when the html param is set, as the HTML of
	# $template with out the layout, for the web UI to put in a page. The template
	# gets it as $info. Errors are not sent via this, but as JSON either way.
	#
	#     $self->render_json_or_html( 'lookup/mail', $result );
	$self->helper(
		render_json_or_html => sub {
			my ( $controller, $template, $info ) = @_;

			if ( !$controller->param('html') ) {
				return $controller->render( json => $info );
			}

			return $controller->render( $template, layout => undef, info => $info );
		}
	);

	my $dnstracer_flags = [];
	if ( ref $toml->{dnstracer_flags} eq 'ARRAY' ) {
		$dnstracer_flags = $toml->{dnstracer_flags};
	}
	$self->helper( dnstracer_flags  => sub { $dnstracer_flags } );
	$self->helper( dnstracer_enable => sub { $toml->{dnstracer_enable}       ? 1                           : 0 } );
	$self->helper( dns_bg_timeout   => sub { defined $toml->{dns_bg_timeout} ? $toml->{dns_bg_timeout} + 0 : 3 } );

	# Optional in-memory cache for /api/domaininfo results. Enabled with
	# domaininfo_cache; entries are considered fresh for domaininfo_cache_ttl
	# seconds (default 300). The store is per worker process.
	my %domaininfo_cache;
	$self->helper( domaininfo_cache         => sub { \%domaininfo_cache } );
	$self->helper( domaininfo_cache_enabled => sub { $toml->{domaininfo_cache} ? 1 : 0 } );
	$self->helper(
		domaininfo_cache_ttl => sub {
			defined $toml->{domaininfo_cache_ttl} ? $toml->{domaininfo_cache_ttl} + 0 : 300;
		}
	);

	# The deployment's own networks, for the dashboard's src/dest_locality
	# dimensions: an address inside any of these counts as Internal. Optional;
	# with none configured Lilith::Stats falls back to the unroutable ranges,
	# so the dimension is useful before it is tuned. An entry outside the
	# address/CIDR character set is dropped with a warning rather than taking
	# every dashboard query down with it.
	my @local_networks;
	if ( ref $toml->{local_networks} eq 'ARRAY' ) {
		for my $network ( @{ $toml->{local_networks} } ) {
			if ( defined $network && !ref $network && $network =~ m{\A[0-9a-fA-F:.]+(?:/[0-9]{1,3})?\z} ) {
				push( @local_networks, $network );
			} else {
				$self->log->warn( 'local_networks entry "'
						. ( defined $network && !ref $network ? $network : '' )
						. '" is not an address or CIDR; ignored' );
			}
		}
	} ## end if ( ref $toml->{local_networks} eq 'ARRAY')
	$self->helper( local_networks => sub { \@local_networks } );

	# Allani log store. An [allani] block with a 'dsn' (plus optional user/pass)
	# points at the PostgreSQL database Allani writes its logs to; when present,
	# the read-only /logs page can browse them. The reader is built lazily and
	# cached (it needs Allani installed for Allani::Sources), so a config without
	# the block, or a missing Allani, simply leaves the feature off.
	my $allani_cfg = ( ref $toml->{allani} eq 'HASH' ) ? $toml->{allani} : undef;
	my $allani_reader;
	$self->helper(
		allani_enabled => sub { ( $allani_cfg && defined $allani_cfg->{dsn} && $allani_cfg->{dsn} ne '' ) ? 1 : 0 }
	);
	$self->helper(
		allani => sub {
			return $allani_reader if $allani_reader;
			require Lilith::Allani;
			$allani_reader = Lilith::Allani->new(
				dsn  => $allani_cfg->{dsn},
				user => $allani_cfg->{user},
				pass => $allani_cfg->{pass},
			);
			return $allani_reader;
		}
	);

	# The features with enough helpers to have a file of their own. Each is given the
	# whole config, from which it takes its own settings.
	$self->plugin( 'Lilith::Web::Plugin::Baphomet'   => $toml );
	$self->plugin( 'Lilith::Web::Plugin::Cape'       => $toml );
	$self->plugin( 'Lilith::Web::Plugin::Escalation' => $toml );
	$self->plugin( 'Lilith::Web::Plugin::GeoIP'      => $toml );
	$self->plugin( 'Lilith::Web::Plugin::Shodan'     => $toml );
	$self->plugin( 'Lilith::Web::Plugin::Virani'     => $toml );

	# A value in a table of results that filters by it when clicked, for the search
	# and logs pages. The click is handled by /js/token-fields.js.
	#
	# Args:
	#
	#   - $filter :: the name of the filter, as the query parameter has it, e.g.
	#     'in_iface'.
	#   - $value :: what to filter by, which is also what is shown.
	#
	# Returns: the link, or '' if there is no value.
	#
	#     <%= filter_link instance => $row->{instance} %>
	$self->helper(
		filter_link => sub {
			my ( $c, $filter, $value ) = @_;

			return '' if !defined($value) || $value eq '';

			# Put together by hand, as link_to is slow enough to notice with one of
			# these in most of the cells of a long table.
			my $escaped = xml_escape($value);
			return Mojo::ByteStream->new( '<a href="#" class="filter-cell" data-filter="'
					. xml_escape($filter)
					. '" data-value="'
					. $escaped . '">'
					. $escaped
					. '</a>' );
		}
	);

	# Referer checking — enforced only when allowed_referers is non-empty in the
	# config.  Each entry is treated as a URL prefix; a request is allowed if its
	# Referer header starts with any of the configured prefixes.
	my @allowed_referers;
	if ( ref $toml->{allowed_referers} eq 'ARRAY' ) {
		@allowed_referers = @{ $toml->{allowed_referers} };
	}
	if (@allowed_referers) {
		$self->hook(
			before_dispatch => sub {
				my $c       = shift;
				my $referer = $c->req->headers->referrer // '';
				for my $allowed (@allowed_referers) {
					return if index( $referer, $allowed ) == 0;
				}
				$c->render(
					json   => { error => 'Forbidden: invalid or missing Referer' },
					status => 403,
				);
			}
		);
	} ## end if (@allowed_referers)

	# Point Mojolicious at share/templates and share/public so the app works
	# both when installed (File::ShareDir path) and when run from the repo.
	unshift @{ $self->renderer->paths }, "$SHARE_DIR/templates";
	unshift @{ $self->static->paths },   "$SHARE_DIR/public";

	my $r = $self->routes;
	$r->get('/')->to( cb => sub { $_[0]->redirect_to('/search') } );
	$r->get('/search')->to('search#index');
	$r->get('/api/search/values')->to('search#filter_values');
	$r->get('/dashboard')->to('dashboard#index');
	$r->get('/api/dashboard/stat')->to('dashboard#stat');
	$r->get('/api/dashboard/top')->to('dashboard#top');
	$r->get('/api/dashboard/timeseries')->to('dashboard#timeseries');
	$r->get('/api/dashboard/countries')->to('dashboard#countries');
	$r->get('/api/dashboard/columns')->to('dashboard#columns');
	$r->get('/api/dashboard/measures')->to('dashboard#measures');
	$r->get('/api/dashboard/layout')->to('dashboard#layout');
	$r->post('/api/dashboard/layout')->to('dashboard#layout_save');
	$r->get('/api/dashboard/boards')->to('dashboard#boards');
	$r->post('/api/dashboard/boards')->to('dashboard#board_create');
	$r->post('/api/dashboard/rename')->to('dashboard#board_rename');
	$r->post('/api/dashboard/delete')->to('dashboard#board_delete');
	$r->post('/api/dashboard/default')->to('dashboard#board_default');
	$r->get('/event/:table/:id')->to('event#view');
	$r->get('/event/:table/:id/body/:which/zip')->to('event#body_zip');
	$r->get('/event/:table/:id/pcap')->to('event#pcap');
	$r->get('/event/cape/:id/cape_results')->to('event#cape_results');
	$r->get('/event/cape/:id/cape_result/*subpath')->to('event#cape_result');
	$r->get('/shodan')->to('shodan#index');
	$r->get('/api/shodan/values')->to('shodan#filter_values');
	$r->get('/logs')->to('logs#index');
	$r->get('/api/logs/values')->to('logs#filter_values');
	$r->get('/logs/:source/:id')->to('logs#view');
	$r->get('/api/ipinfo/*ip')->to('api#ipinfo');
	$r->get('/api/shodan/neighborhood/*ip')->to('api#shodan_neighborhood');
	$r->get('/api/domaininfo/*domain')->to('api#domaininfo');
	$r->get('/api/httpsinfo/*domain')->to('api#httpsinfo');
	$r->get('/api/mailinfo/*domain')->to('api#mailinfo');
	$r->get('/api/virani/sets/:remote')->to('api#virani_sets');
	$r->get('/api/virani/pcap')->to('api#virani_pcap');
	$r->get('/api/virani/cached/:remote')->to('api#virani_cached_list');
	$r->get('/api/virani/cached/:remote/pcap/:id')->to('api#virani_cached_pcap');
	$r->get('/api/virani/cached/:remote/meta/:id')->to('api#virani_cached_meta');
	$r->get('/escalation')->to('escalation#index');
	$r->get('/escalation/edit')->to( 'escalation#index', mode => 'edit' );
	$r->get('/api/escalation/types')->to('escalation#types');
	$r->get('/api/escalation/targets')->to('escalation#targets');
	$r->post('/api/escalation/targets')->to('escalation#target_save');
	$r->post('/api/escalation/targets/:id/delete')->to('escalation#target_delete');
	$r->post('/api/escalation/targets/:id/test')->to('escalation#target_test');
	$r->post('/api/escalation/escalate')->to('escalation#escalate');
	$r->get('/api/escalation/history/:table/:id')->to('escalation#history');
	$r->get('/cape_submit')->to('cape_submit#index');
	$r->post('/api/cape_submit/submit')->to('cape_submit#submit');
	$r->get('/auto_escalation')->to('auto_escalation#index');
	$r->get('/api/auto_escalation/rules')->to('auto_escalation#rules');
	$r->post('/api/auto_escalation/rules')->to('auto_escalation#save');
	$r->post('/api/auto_escalation/rules/:id/delete')->to('auto_escalation#delete');
	$r->post('/api/auto_escalation/rules/:id/toggle')->to('auto_escalation#toggle');
	$r->post('/api/auto_escalation/preview')->to('auto_escalation#preview');
} ## end sub startup

1;

=head1 AUTHOR

Zane C. Bowers-Hadley, C<< <vvelox at vvelox.net> >>

=head1 LICENSE AND COPYRIGHT

This software is Copyright (c) 2022 by Zane C. Bowers-Hadley.

This is free software, licensed under:

  The Artistic License 2.0 (GPL Compatible)

=cut
