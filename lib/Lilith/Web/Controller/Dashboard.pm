package Lilith::Web::Controller::Dashboard;

use Mojo::Base 'Mojolicious::Controller';
use Lilith ();

# The noisy classification the search page also hides by default. The dashboard
# shows it unless the "Show GPCD" checkbox is cleared (show_gpcd=0).
my $GPCD = 'Generic Protocol Command Decode';

# Widget model: the types a saved layout may contain and the config keys each may
# carry. Anything else is dropped when a layout is stored, so an arbitrary posted
# body cannot smuggle unknown widget types or config into the database.
my %WIDGET_TYPE = map { $_ => 1 } qw( timeseries top countries stat );
# 'table', when a widget carries its own valid one, lets a single board span
# tables; a widget with none reads the board's table. See layout_save for how
# an invalid table value is dropped (unlike the free-string config keys).
my %CONFIG_KEY = map { $_ => 1 } qw( column group_by limit style measure table metric label abbrev bucket );

# what a board or a widget may read: the alert tables and the Allani log sources
my %LOG_SOURCE  = map { $_ => 1 } qw( syslog http http_error );
my %DATA_SOURCE = map { $_ => 1 } ( keys(%Lilith::alert_table_for), keys(%LOG_SOURCE) );

# time buckets a board or a timeseries widget may request: a date_trunc unit, or
# 'auto' (the frontend sizes that to the window before it reaches the API).
my $BUCKET_RE = qr/\A(?:auto|minute|hour|day|week|month)\z/;

=head1 NAME

Lilith::Web::Controller::Dashboard - dashboard page and its aggregation API.

=head1 DESCRIPTION

Serves the C</dashboard> shell and the C</api/dashboard/*> JSON endpoints that
back its charts. The C<table> param of those is either an alert table, read via
L<Lilith::Stats>, or an Allani log source, C<syslog>, C<http>, or C<http_error>,
read via L<Lilith::Allani>. Both check every column/bucket/measure against a fixed
set of accepted values, so request parameters are passed straight through and a bad
one comes back as a 400 rather than reaching SQL.

=cut

# Shared parameter parsing: the table type (defaulted/sanitized like Search) and
# the go_back_minutes window (Lilith::Stats re-validates, but keep the shell and
# the API consistent).
#
# Args: none beyond the controller. Everything comes off the query string:
# 'table', 'go_back_minutes', 'show_gpcd', and the optional absolute
# 'start'/'end' bounds.
#
# Returns: the list ( $table, $minutes, %filter ) -- the short table type, the
# relative window, and the filter pairs to spread into every Lilith::Stats
# call. The filter carries exclude_classification unless GPCD was asked for,
# plus start and/or end when an absolute range was given (Stats prefers those
# over the relative window), plus the config-derived values the dynamic
# dimensions read: the Shodan ttl/source for freshness (and the coverage
# tile), and local_networks for locality. Bad values are replaced with the
# defaults rather than refused, since this also serves the page shell.
#
#     my ( $table, $mins, @filter ) = $self->_params;
#     $stats->total( table => $table, go_back_minutes => $mins, @filter );
sub _params {
	my $self = shift;

	my $table = $self->param('table') // 'suricata';
	$table = 'suricata' unless $self->valid_alert_table($table);

	my $mins = $self->param('go_back_minutes');
	$mins = 1440 unless defined $mins && $mins =~ /^[0-9]+$/;

	# GPCD is noisy, so it is hidden by default (like the search page); the
	# checkbox, when set, posts show_gpcd=1 to include it. When hidden we pass
	# exclude_classification through to every Lilith::Stats call (Stats ignores it
	# for cape, which has no classification).
	my $sg     = $self->param('show_gpcd');
	my @filter = ( defined $sg && $sg eq '1' ) ? () : ( exclude_classification => $GPCD );

	# An optional absolute start/end range, spread into every Stats call alongside
	# the exclude; Lilith::Stats prefers it over the now-relative go_back_minutes.
	for my $bound (qw( start end )) {
		my $val = $self->param($bound);
		push( @filter, ( $bound => $val ) ) if defined $val && $val ne '';
	}

	# What the dynamic dimensions mean here is the config's business, not the
	# request's: the freshness rule is the one the reads elsewhere apply, and
	# Internal is this deployment's networks. Stats ignores these where they do
	# not apply.
	push(
		@filter,
		ttl            => $self->shodan_cache_ttl,
		source         => $self->shodan_source,
		local_networks => $self->local_networks,
	);

	return ( $table, $mins, @filter );
} ## end sub _params

# A dashboard name a user may create: trimmed, 1-64 chars of a conservative set,
# so a board name is safe to show and to round-trip. Returns the cleaned name or
# undef when it does not qualify. Plain function, not a method.
#
# The accepted set is deliberately narrower than what would merely be safe: a
# board name goes in a URL, a menu, and a delete confirmation, so letters,
# digits, space, dot, underscore, and dash are all it needs.
#
# Args:
#
#   - $name :: the name as posted, e.g. ' SOC overview '. undef is accepted and
#     simply does not qualify.
#
# Returns: the trimmed name as a string, or undef when it is empty, longer than
# 64 characters, or carries anything outside the accepted set. Callers treat
# undef as a 400 rather than silently storing a name the user did not type.
#
#     _clean_name(' SOC overview ');    # 'SOC overview'
#     _clean_name('rm -rf /');          # undef
sub _clean_name {
	my ($name) = @_;
	return undef unless defined $name;
	$name =~ s/^\s+//;
	$name =~ s/\s+$//;
	return undef unless length $name && length $name <= 64;
	return undef unless $name =~ /\A[A-Za-z0-9 ._-]+\z/;
	return $name;
}

# The view state a board may carry, cleaned the same way widget config is:
# the table type, the go_back_minutes window, and the show_gpcd flag. Unknown
# keys and bad values are dropped, so a posted settings blob cannot smuggle
# anything into storage. Plain function, not a method.
#
# Dropping rather than refusing is deliberate here: settings are saved as a side
# effect of ordinary editing, so a board written by a newer Lilith that carries
# a setting this one does not know about still saves, minus the setting it
# cannot honour.
#
# Args:
#
#   - $settings :: the view state as posted, a hash ref. Read for 'table' (an
#     alert table or an Allani log source), 'go_back_minutes' (a positive
#     integer), 'show_gpcd' (a flag), and 'bucket' (a date_trunc unit or
#     'auto'). Anything else is dropped.
#
# Returns: a hash ref holding only the keys that were present and valid, ready
# to store as jsonb. Something that is not a hash ref at all gives an empty
# hash ref.
#
#     _clean_settings( { table => 'sagan', go_back_minutes => 60, nope => 1 } );
#     # { table => 'sagan', go_back_minutes => 60 }
sub _clean_settings {
	my ($settings) = @_;
	return {} unless ref $settings eq 'HASH';

	my %clean;
	# the board default table: an alert table, or an Allani log source when one is
	# configured (a following widget then reads that log). Same set as a widget's
	# own table override.
	my $table = $settings->{table};
	$clean{table} = $table if defined $table && $DATA_SOURCE{$table};

	my $mins = $settings->{go_back_minutes};
	$clean{go_back_minutes} = int($mins) if defined $mins && $mins =~ /\A[0-9]+\z/ && $mins > 0;

	$clean{show_gpcd} = ( $settings->{show_gpcd} ? 1 : 0 ) if exists $settings->{show_gpcd};

	# the board's default time bucket (a timeseries widget may still override it)
	my $bucket = $settings->{bucket};
	$clean{bucket} = '' . $bucket if defined $bucket && $bucket =~ $BUCKET_RE;

	return \%clean;
} ## end sub _clean_settings

=head2 index

C<GET /dashboard> -- the shell page. Data is pulled by the browser from the API
endpoints below, so this renders even when the database is unreachable.

=cut

sub index {
	my $self = shift;
	my ( $table, $mins ) = $self->_params;
	my $sg = $self->param('show_gpcd');
	$self->stash(
		table           => $table,
		go_back_minutes => $mins,
		show_gpcd       => ( defined $sg && $sg eq '1' ) ? 1 : 0,
	);
	return;
} ## end sub index

# What the widget being asked about reads, and what to ask it with: the alert
# tables via Lilith::Stats or the logs via Lilith::Allani, by the table param. The
# two take the same options, other than what they call the thing to read from.
#
# Only for use inside of render_json_or_400, as it dies if it is a log source and
# there is no Allani configured.
#
# Args: none beyond the controller.
#
# Returns: the list ( $reader, $name, %options ), being the object to call, the
# table or source it is to read, and what to pass to any of its methods that query.
#
#     my ( $reader, $name, @options ) = $self->_reader;
#     $reader->total(@options);
sub _reader {
	my $self = shift;

	my ( $table, $minutes, @filter ) = $self->_params;
	my $source = $self->param('table') // '';
	if ( !$LOG_SOURCE{$source} ) {
		return ( $self->lilith->stats, $table, table => $table, go_back_minutes => $minutes, @filter );
	}

	die("Allani is not configured\n") if !$self->allani_enabled;

	# source goes last, as @filter has one as well, being which Shodan tier to use
	return ( $self->allani, $source, go_back_minutes => $minutes, @filter, source => $source );
} ## end sub _reader

# The query params that were given something, as pairs to pass on.
#
# Args:
#
#   - @names :: the names of the params, which are also what they are passed on as.
#
# Returns: a list of name and value pairs, without those that are not there or
# are empty.
#
#     $reader->top( @options, $self->_given(qw( column limit )) );
sub _given {
	my ( $self, @names ) = @_;

	return map { $_ => $self->param($_) } grep { ( $self->param($_) // '' ) ne '' } @names;
}

=head2 stat

C<GET /api/dashboard/stat?table=&metric=&column=> -- a single number for a stat
(text) widget, as C<< { value, label } >>. C<metric> is C<total>, C<distinct> (of
C<column>), C<escalated>, C<busiest> (the top value of C<column>), or one of the
Shodan pair for either end -- C<shodan_src_coverage> / C<shodan_dest_coverage>
(how many of the window's addresses on that end C<shodan_cache> has an answer
for, which is what says how much of it the matching C<shodan_*> dimensions
describe) and C<shodan_src_staleness> / C<shodan_dest_staleness> (how many of
those answers are past the configured TTL, or from the other Shodan tier, and so
would no longer be read). C<escalated> and the Shodan ones are only for the alert
tables, and are a 400 for a log source.

=cut

sub stat {
	my $self   = shift;
	my $metric = $self->param('metric') // 'total';
	my $column = $self->param('column') // '';

	return $self->render_json_or_400(
		sub {
			my ( $reader, $name, @options ) = $self->_reader;
			my $is_log = $LOG_SOURCE{$name};

			if ( $is_log && $metric =~ /\A(?:escalated\z|shodan_)/ ) {
				die("This metric is not available for logs\n");
			}
			if ( $metric eq 'distinct' ) {
				return { value => $reader->distinct( @options, column => $column ), label => 'Unique ' . $column };
			}
			if ( $metric eq 'busiest' ) {
				my ($busiest) = @{ $reader->top( @options, column => $column, limit => 1 ) };
				return {
					value => ( $busiest ? $busiest->{value} . ' (' . $busiest->{count} . ')' : undef ),
					label => 'Busiest ' . $column,
				};
			}
			if ( $metric eq 'escalated' ) {
				return { value => $reader->escalated(@options), label => 'Escalated' };
			}
			if ( $metric =~ /\Ashodan_(src|dest)_(coverage|staleness)\z/ ) {
				my ( $side, $half ) = ( $1, $2 );
				my $end = $side eq 'src' ? 'sources' : 'destinations';

				# both halves, not just the percentage: 60% of five addresses and
				# 60% of five thousand are not the same statement about how much
				# the enrichment panels beside it describe
				my $coverage = $reader->shodan_coverage( @options, side => $side );
				my @parts
					= $half eq 'staleness' ? qw( stale_percent stale enriched ) : qw( percent enriched addresses );
				my ( $percent, $some, $all ) = @{$coverage}{@parts};
				return { value => "$percent% ($some/$all)", label => "Shodan $half ($end)" };
			} ## end if ( $metric =~ /\Ashodan_(src|dest)_(coverage|staleness)\z/)
			return { value => $reader->total(@options), label => ( $is_log ? 'Total rows' : 'Total alerts' ) };
		}
	);
} ## end sub stat

=head2 top

C<GET /api/dashboard/top?table=&column=&limit=&measure=> -- the most common values
of a column, as C<< { rows => [ { value, count }, ... ] } >>.

=cut

sub top {
	my $self = shift;

	return $self->render_json_or_400(
		sub {
			my ( $reader, $name, @options ) = $self->_reader;
			return { rows => $reader->top( @options, $self->_given(qw( column limit measure )) ) };
		}
	);
} ## end sub top

=head2 timeseries

C<GET /api/dashboard/timeseries?table=&bucket=&group_by=&top_groups=&measure=> --
counts bucketed over time, optionally split by a column. Returns
C<< { grouped => 0|1, rows => [ ... ] } >>.

Grouping by C<shodan_src_freshness> / C<shodan_dest_freshness> with the
matching distinct-IP measure charts the coverage stat over time: per bucket,
that end's distinct addresses split into C<Enriched> / C<Stale> /
C<Not looked up> -- has the C<lilith shodan_cache> timer been keeping up. An
ordinary grouped query; the freshness rule rides in from the config via
C<_params>.

=cut

sub timeseries {
	my $self = shift;

	return $self->render_json_or_400(
		sub {
			my ( $reader, $name, @options ) = $self->_reader;
			my %given = $self->_given(qw( bucket group_by top_groups measure ));
			return { grouped => ( $given{group_by} ? 1 : 0 ), rows => $reader->timeseries( @options, %given ) };
		}
	);
} ## end sub timeseries

=head2 countries

C<GET /api/dashboard/countries?table=> -- top source countries, resolved from the
busiest source IPs through the GeoIP databases the web UI already opens. Returns
C<< { enabled => 0|1, rows => [ { country, count }, ... ] } >>; C<enabled> is 0
(and rows empty) when no MMDB is configured, so the panel can note that rather
than showing everything as unknown.

=cut

sub countries {
	my $self = shift;

	return $self->render( json => { enabled => 0, rows => [] } )
		unless scalar @{ $self->geoip_mmdbs };

	return $self->render_json_or_400(
		sub {
			# Aggregate the busiest source IPs into countries. Only the top IPs are
			# geolocated, so this is the country breakdown of the top talkers, not
			# every row -- enough for a dashboard and cheap.
			my ( $reader, $name, @options ) = $self->_reader;
			my $ips
				= $LOG_SOURCE{$name}
				? $reader->top_ips( @options, limit => 500 )
				: $reader->top( @options, column => 'src_ip', limit => 500 );
			return $self->countries_from_top($ips);
		}
	);
} ## end sub countries

=head2 layout

C<GET /api/dashboard/layout?name=> -- one saved dashboard board, as
C<< { name, layout => [ { id, x, y, w, h }, ... ], settings, is_default } >>.
With no C<name> the default board (the one flagged C<is_default>) is returned.
Falls back to an empty layout (the panels' built-in default positions) when the
board is not saved.

=cut

sub layout {
	my $self  = shift;
	my $name  = $self->param('name');
	my $named = defined $name && $name ne '';
	return $self->render_json_or_400(
		sub {
			my $board = $self->lilith->dashboard_get( $named ? ( name => $name ) : () );
			return $board if $board;
			return {
				name       => $named ? $name : 'default',
				layout     => [],
				settings   => {},
				is_default => $named ? 0 : 1,
			};
		}
	);
} ## end sub layout

=head2 columns

C<GET /api/dashboard/columns?table=> -- the columns a widget on that table may
group/count by, as C<< { table, columns => [ ... ] } >>. Drives the widget
config pickers from the same set of accepted columns the API validates against.

=cut

sub columns {
	my $self = shift;
	return $self->render_json_or_400(
		sub {
			my ( $reader, $name ) = $self->_reader;
			return { table => $name, columns => $reader->columns($name) };
		}
	);
}

=head2 measures

C<GET /api/dashboard/measures?table=> -- the measures a top/timeseries widget on
that table may aggregate by, as C<< { table, measures => [ { name, label } ] } >>.

=cut

sub measures {
	my $self = shift;
	return $self->render_json_or_400(
		sub {
			my ( $reader, $name ) = $self->_reader;
			return { table => $name, measures => $reader->measures($name) };
		}
	);
}

=head2 layout_save

C<POST /api/dashboard/layout> -- persist a dashboard board. The body is JSON
C<< { name, layout => [ { id, type, config, x, y, w, h }, ... ], settings } >>;
a missing/invalid layout array is a 400. C<name> defaults to the C<default>
board and, when given, must be a valid board name. Widgets without a known type,
any unknown config keys, and unknown settings keys are dropped.

=cut

sub layout_save {
	my $self = shift;

	my $body = $self->req->json;
	unless ( ref $body eq 'HASH' && ref $body->{layout} eq 'ARRAY' ) {
		return $self->render_error('expected a JSON body with a layout array');
	}

	# name defaults to the default board when omitted (back-compat with the
	# single-board API); when supplied it must be a valid board name.
	my $name;
	if ( defined $body->{name} && $body->{name} ne '' ) {
		$name = _clean_name( $body->{name} );
		return $self->render_error('invalid dashboard name')
			unless defined $name;
	}

	# Keep only known widget types, their known config keys, and the integer
	# geometry, so an arbitrary posted body cannot smuggle anything into storage.
	my @clean;
	for my $w ( @{ $body->{layout} } ) {
		next unless ref $w eq 'HASH'   && defined $w->{id};
		next unless defined $w->{type} && $WIDGET_TYPE{ $w->{type} };

		my %cfg;
		if ( ref $w->{config} eq 'HASH' ) {
			for my $k ( keys %{ $w->{config} } ) {
				next unless $CONFIG_KEY{$k};
				my $v = $w->{config}{$k};
				next if ref $v;
				if ( $k eq 'limit' ) {
					$cfg{$k} = int($v);
				} elsif ( $k eq 'table' ) {
					# a widget's own source lets one board mix alert tables and Allani
					# log sources; an invalid value is dropped so the widget falls back
					# to the board table
					$cfg{$k} = '' . $v if $DATA_SOURCE{$v};
				} elsif ( $k eq 'metric' ) {
					# the stat (text) widget's metric; invalid values are dropped
					$cfg{$k} = '' . $v
						if $v =~ /\A(?:total|distinct|escalated|busiest|shodan_(?:src|dest)_(?:coverage|staleness))\z/;
				} elsif ( $k eq 'label' ) {
					$cfg{$k} = substr( '' . $v, 0, 60 );
				} elsif ( $k eq 'abbrev' ) {
					# stat (text) widget: numbers are exact by default; this opts into
					# abbreviating them (2010 -> 2k)
					$cfg{$k} = $v ? 1 : 0;
				} elsif ( $k eq 'bucket' ) {
					# timeseries widget's per-widget bucket override; invalid values are
					# dropped so the widget falls back to the board bucket
					$cfg{$k} = '' . $v if $v =~ $BUCKET_RE;
				} else {
					$cfg{$k} = '' . $v;
				}
			} ## end for my $k ( keys %{ $w->{config} } )
		} ## end if ( ref $w->{config} eq 'HASH' )

		push(
			@clean,
			{
				id     => '' . $w->{id},
				type   => $w->{type},
				config => \%cfg,
				x      => int( $w->{x} // 0 ),
				y      => int( $w->{y} // 0 ),
				w      => int( $w->{w} // 1 ),
				h      => int( $w->{h} // 1 ),
			}
		);
	} ## end for my $w ( @{ $body->{layout} } )

	my $settings = _clean_settings( $body->{settings} );

	return $self->render_json_or_400(
		sub {
			$self->lilith->dashboard_save(
				( defined $name ? ( name => $name ) : () ),
				layout   => \@clean,
				settings => $settings,
			);
			return { ok => 1, count => scalar @clean };
		}
	);
} ## end sub layout_save

=head2 boards

C<GET /api/dashboard/boards> -- the list of saved boards for the picker, as
C<< { boards => [ { name, is_default, updated }, ... ], default } >>.

=cut

sub boards {
	my $self = shift;
	return $self->render_json_or_400(
		sub {
			my $list = $self->lilith->dashboard_list;
			my ($default) = map { $_->{name} } grep { $_->{is_default} } @$list;
			return { boards => $list, default => $default };
		}
	);
} ## end sub boards

=head2 board_create

C<POST /api/dashboard/boards> -- create a new empty board. Body is
C<< { name } >>; an invalid name is a 400, and a name already in use is a 400.

=cut

sub board_create {
	my $self = shift;
	my $body = $self->req->json;
	my $name = ( ref $body eq 'HASH' ) ? _clean_name( $body->{name} ) : undef;
	return $self->render_error('invalid dashboard name')
		unless defined $name;

	return $self->render_json_or_400(
		sub {
			die "a dashboard named '$name' already exists\n"
				if $self->lilith->dashboard_get( name => $name );
			$self->lilith->dashboard_save( name => $name, layout => [], settings => {} );
			return { ok => 1, name => $name };
		}
	);
} ## end sub board_create

=head2 board_rename

C<POST /api/dashboard/rename> -- rename a board. Body is C<< { name, to } >>; an
invalid/missing name or a collision with an existing board is a 400.

=cut

sub board_rename {
	my $self = shift;
	my $body = $self->req->json;
	my $from = ( ref $body eq 'HASH' ) ? $body->{name}              : undef;
	my $to   = ( ref $body eq 'HASH' ) ? _clean_name( $body->{to} ) : undef;
	return $self->render_error('missing source name')
		unless defined $from && $from ne '';
	return $self->render_error('invalid target name')
		unless defined $to;

	return $self->render_json_or_400(
		sub {
			die "no dashboard named '$from'\n" unless $self->lilith->dashboard_get( name => $from );
			die "a dashboard named '$to' already exists\n"
				if $to ne $from && $self->lilith->dashboard_get( name => $to );
			$self->lilith->dashboard_rename( name => $from, to => $to );
			return { ok => 1, name => $to };
		}
	);
} ## end sub board_rename

=head2 board_delete

C<POST /api/dashboard/delete> -- delete a board. Body is C<< { name } >>. The
default board and the last remaining board are protected (400).

=cut

sub board_delete {
	my $self = shift;
	my $body = $self->req->json;
	my $name = ( ref $body eq 'HASH' ) ? $body->{name} : undef;
	return $self->render_error('missing dashboard name')
		unless defined $name && $name ne '';

	return $self->render_json_or_400(
		sub {
			my $board = $self->lilith->dashboard_get( name => $name );
			die "no dashboard named '$name'\n" unless $board;
			die "cannot delete the default dashboard; set another as default first\n"
				if $board->{is_default};
			die "cannot delete the only dashboard\n"
				if @{ $self->lilith->dashboard_list } <= 1;
			$self->lilith->dashboard_delete( name => $name );
			return { ok => 1 };
		}
	);
} ## end sub board_delete

=head2 board_default

C<POST /api/dashboard/default> -- make a board the default (loaded first). Body
is C<< { name } >>. Moves the C<is_default> flag off every other board.

=cut

sub board_default {
	my $self = shift;
	my $body = $self->req->json;
	my $name = ( ref $body eq 'HASH' ) ? $body->{name} : undef;
	return $self->render_error('missing dashboard name')
		unless defined $name && $name ne '';

	return $self->render_json_or_400(
		sub {
			die "no dashboard named '$name'\n" unless $self->lilith->dashboard_get( name => $name );
			$self->lilith->dashboard_set_default( name => $name );
			return { ok => 1, default => $name };
		}
	);
} ## end sub board_default

1;
