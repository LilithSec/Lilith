package Lilith::Web::Controller::Logs;

use Mojo::Base 'Mojolicious::Controller';
use JSON           ();
use Lilith::DBUtil qw(decode_json_text);

# How many values a filter field's dropdown is offered, matching the search
# page's cap: the list is fetched once per field and filtered in the browser as
# someone types.
my $VALUE_SUGGESTION_LIMIT = 200;

=head1 NAME

Lilith::Web::Controller::Logs - browse the logs stored in Allani.

=head1 DESCRIPTION

Serves the C</logs> search page and the C</logs/:source/:id> record view over a
configured Allani log store (the C<[allani]> block in the config). Reached via
the C<allani> helper, a L<Lilith::Allani> reader; the page is inert (and the nav
entry hidden) unless C<allani_enabled>.

=cut

=head2 index

C<GET /logs> -- the log search form and results. Mirrors the alert Search page:
a sanitized C<source>, a C<go_back_minutes> window, C<limit>/C<offset>, an
C<order_dir>, and per-source filters, each submitted as one query parameter per
value and matched as any of them -- except C<message>, whose values must by
default all appear in the line; C<message_match=OR> makes it any-of too.
With C<partial=1> only the results fragment is rendered (for auto-refresh).

=cut

sub index {
	my $self = shift;

	# Building the reader can die (e.g. [allani] set but Allani not installed);
	# treat that as the feature being unavailable rather than a 500.
	my ( $reader, $error );
	if ( $self->allani_enabled ) {
		eval { $reader = $self->allani };
		$error = $@ if $@;
	} else {
		$error = 'Allani is not configured; add an [allani] block to the config.';
	}
	my $sources = $reader ? $reader->sources : [];

	my $source = $self->param('source') // 'syslog';
	$source = 'syslog' unless $reader && $reader->valid_source($source);

	my $go_back_minutes = $self->param('go_back_minutes') // 1440;
	my $limit           = $self->param('limit')           // 100;
	my $offset          = $self->param('offset')          // 0;
	my $order_dir       = $self->param('order_dir')       // 'DESC';
	$order_dir = 'DESC' unless $order_dir =~ /^(?:ASC|DESC)$/;

	# Optional time anchor (deep-linked from the event view): show rows within
	# 'window' minutes either side of 'around' instead of the now-relative
	# window. The reader validates/binds both; blank 'around' just means unset.
	my $around = $self->param('around');
	my $window = $self->param('window');
	undef $around if defined $around && $around eq '';

	# Optional absolute range from the time control (start/end); the reader binds
	# them and prefers them over the now-relative go_back_minutes.
	my $start = $self->param('start');
	my $end   = $self->param('end');
	undef $start if defined $start && $start eq '';
	undef $end   if defined $end   && $end eq '';

	# Forward only the filter params this source accepts (the reader derives that
	# set of accepted filters from Allani::Sources), so a param meant for another
	# source cannot reach the query. The fields are multi valued -- one query
	# parameter per value -- so each filter goes over as an array ref, matched as
	# any of its values (message excepted: the reader ANDs its terms unless
	# message_match is 'OR'). The reader treats anything but 'OR' as 'AND';
	# normalized here too so the template's select reflects what actually ran.
	my $message_match = uc( $self->param('message_match') // 'AND' );
	$message_match = 'AND' unless $message_match eq 'OR';
	my %filters;
	my %source_filters;
	if ($reader) {
		%source_filters = map { $_ => 1 } @{ $reader->filters($source) };
		for my $name ( keys %source_filters ) {
			my @values = grep { defined($_) && $_ ne '' } @{ $self->every_param($name) };
			$filters{$name} = \@values if @values;
		}
	}

	my $result;
	if ($reader) {
		eval {
			$result = $reader->search(
				source          => $source,
				go_back_minutes => $go_back_minutes,
				order_dir       => $order_dir,
				limit           => $limit,
				offset          => $offset,
				filters         => \%filters,
				message_match   => $message_match,
				( defined $around ? ( around => $around, window_minutes => $window ) : () ),
				( defined $start  ? ( start  => $start )                             : () ),
				( defined $end    ? ( end    => $end )                               : () ),
			);
		};
		$error = $@ if $@;
	} ## end if ($reader)

	$self->stash(
		sources => $sources,
		source  => $source,

		# which filters the source accepts, for the results fragment's
		# click-to-filter cells (a cell is only clickable when the column
		# it shows can actually be filtered on)
		source_filters => \%source_filters,

		result          => $result,
		error           => $error,
		message_match   => $message_match,
		go_back_minutes => $go_back_minutes,
		order_dir       => $order_dir,
		limit           => $limit,
		offset          => $offset,
		around          => $around,
		window          => ( $window // 60 ),
	);

	if ( $self->param('partial') && defined $result ) {
		return $self->render( 'logs/_results', layout => undef );
	}

	return;
} ## end sub index

=head2 view

C<GET /logs/:source/:id> -- one log record, with its C<raw> JSON pretty-printed.

=cut

sub view {
	my $self = shift;

	my $source = $self->param('source');
	my $id     = $self->param('id');

	unless ( $self->allani_enabled ) {
		return $self->render( text => 'Allani is not configured', status => 404 );
	}

	my $reader = $self->allani;
	my ( $row, $error, $pretty_raw );
	eval { $row = $reader->row( $source, $id ); };
	$error = $@ if $@;

	if ( $row && defined $row->{raw} ) {
		my $decoded = ref $row->{raw} ? $row->{raw} : decode_json_text( $row->{raw} );
		if ( ref $decoded ) {
			eval { $pretty_raw = JSON->new->pretty->canonical->encode($decoded); };
		} else {
			$pretty_raw = $row->{raw};
		}
	}

	$self->stash(
		source     => $source,
		id         => $id,
		row        => $row,
		error      => $error,
		pretty_raw => $pretty_raw,
	);

	return;
} ## end sub view

=head2 stat

C<GET /api/logs/stat?metric=&column=> -- a single number for a stat (text)
widget, as C<< { value, label } >>. C<metric> is C<total>, C<distinct> (of
C<column>), or C<busiest> (the top value of C<column>).

=cut

sub stat {
	my $self = shift;
	my ( $source, $mins, @range ) = $self->_dparams;
	my $metric = $self->param('metric') // 'total';
	my $column = $self->param('column');

	return $self->_ljson(
		sub {
			my $r = shift;
			if ( $metric eq 'distinct' ) {
				return {
					value => $r->distinct( source => $source, column => $column, go_back_minutes => $mins, @range ),
					label => 'Unique ' . ( $column // '' ),
				};
			}
			if ( $metric eq 'busiest' ) {
				my $rows
					= $r->top( source => $source, column => $column, limit => 1, go_back_minutes => $mins, @range );
				my $busiest = $rows->[0];
				return {
					value => ( $busiest ? $busiest->{value} . ' (' . $busiest->{count} . ')' : undef ),
					label => 'Busiest ' . ( $column // '' ),
				};
			}
			return {
				value => $r->total( source => $source, go_back_minutes => $mins, @range ),
				label => 'Total rows'
			};
		}
	);
} ## end sub stat

=head2 top

C<GET /api/logs/top?column=&limit=&measure=> -- the top values of a dimension,
as C<< { rows => [ { value, count }, ... ] } >>. C<measure> (default count)
selects what C<count> holds.

=cut

sub top {
	my $self = shift;
	my ( $source, $mins, @range ) = $self->_dparams;
	my $column  = $self->param('column');
	my $limit   = $self->param('limit');
	my $measure = $self->param('measure');
	return $self->_ljson(
		sub {
			my $r    = shift;
			my $rows = $r->top(
				source          => $source,
				column          => $column,
				go_back_minutes => $mins,
				@range,
				( defined $limit   && $limit ne ''   ? ( limit   => $limit )   : () ),
				( defined $measure && $measure ne '' ? ( measure => $measure ) : () ),
			);
			return { rows => $rows };
		}
	);
} ## end sub top

=head2 timeseries

C<GET /api/logs/timeseries?bucket=&group_by=&measure=> -- counts bucketed over
time, as C<< { rows, bucket, grouped } >>. With C<group_by> each row carries a
C<group> and C<grouped> is 1 (for a stacked chart); C<bucket> is the unit
actually used, so an C<auto> request can be labelled.

=cut

sub timeseries {
	my $self = shift;
	my ( $source, $mins, @range ) = $self->_dparams;
	my $bucket   = $self->param('bucket');
	my $group_by = $self->param('group_by');
	my $measure  = $self->param('measure');
	my $grouped  = ( defined $group_by && $group_by ne '' ) ? 1 : 0;
	return $self->_ljson(
		sub {
			my $r    = shift;
			my $rows = $r->timeseries(
				source          => $source,
				go_back_minutes => $mins,
				@range,
				( defined $bucket && $bucket ne ''   ? ( bucket   => $bucket )   : () ),
				( $grouped                           ? ( group_by => $group_by ) : () ),
				( defined $measure && $measure ne '' ? ( measure  => $measure )  : () ),
			);
			return { rows => $rows, bucket => $r->bucket( $bucket, $mins ), grouped => $grouped };
		}
	);
} ## end sub timeseries

=head2 countries

C<GET /api/logs/countries> -- the busiest source countries for the source/window,
resolved from the top source IPs through the GeoIP databases the web UI opens, as
C<< { enabled => 0|1, rows => [ { country, count }, ... ] } >>. C<enabled> is 0
(rows empty) when no MMDB is configured. Mirrors the alert dashboard's panel.

=cut

sub countries {
	my $self = shift;
	my ( $source, $mins, @range ) = $self->_dparams;

	return $self->render( json => { enabled => 0, rows => [] } )
		unless scalar @{ $self->geoip_mmdbs };

	return $self->_ljson(
		sub {
			my $r = shift;
			return $self->countries_from_top(
				$r->top_ips( source => $source, go_back_minutes => $mins, limit => 500, @range ) );
		}
	);
} ## end sub countries

=head2 columns

C<GET /api/logs/columns?source=> -- the dimensions a widget on that source may
group/count by, as C<< { source, columns => [ ... ] } >>. Lets the alert
dashboard's log widgets drive their config pickers, mirroring
C</api/dashboard/columns>.

=cut

sub columns {
	my $self   = shift;
	my $source = $self->param('source') // 'syslog';
	return $self->_ljson( sub { return { source => $source, columns => $_[0]->dims($source) }; } );
}

=head2 measures

C<GET /api/logs/measures?source=> -- the measures a widget on that source may
aggregate by, as C<< { source, measures => [ { name, label } ] } >>.

=cut

sub measures {
	my $self   = shift;
	my $source = $self->param('source') // 'syslog';
	return $self->_ljson( sub { return { source => $source, measures => $_[0]->measures($source) }; } );
}

=head2 filter_values

C<GET /api/logs/values?source=&column=> -- what a filter field's dropdown
offers: the most common values of that column over the window the search itself
covers (C<go_back_minutes>, or an explicit C<start>/C<end>), most common first,
as C<< { source, column, values => [ { value, count }, ... ] } >>. The /logs
counterpart of C</api/search/values>.

The column is not vetted here: the reader dies on one the source cannot be
grouped by, which C<_ljson> turns into a 400 -- so a filter field whose column
has no value list simply offers nothing and stays free text.

=cut

sub filter_values {
	my $self = shift;
	my ( $source, $mins, @range ) = $self->_dparams;
	my $column = $self->param('column');

	return $self->_ljson(
		sub {
			my $rows = $_[0]->top(
				source          => $source,
				column          => $column,
				go_back_minutes => $mins,
				limit           => $VALUE_SUGGESTION_LIMIT,
				@range,
			);
			return { source => $source, column => $column, values => $rows };
		}
	);
} ## end sub filter_values

# Shared source/window parsing for the dashboard API: the source, the relative
# window, and an absolute start/end range as a (possibly empty) list of pairs the
# caller spreads into the reader. The source is validated by the reader (a bad
# one dies -> 400 via _ljson), so it is passed through as-is.
#
# The counterpart to Lilith::Web::Controller::Dashboard's _params, for the log
# sources rather than the alert tables. There is no GPCD exclude here -- log
# lines have no classification -- so the extra pairs are only ever the absolute
# range.
#
# Args: none beyond the controller. Everything comes off the query string:
# 'source', 'go_back_minutes', and the optional 'start'/'end' bounds.
#
# Returns: the list ( $source, $minutes, %range ) -- the selector key, the
# relative window, and the absolute bounds to spread into the reader call when
# they were given.
#
#     my ( $source, $mins, @range ) = $self->_dparams;
#     $reader->top( source => $source, go_back_minutes => $mins, @range );
sub _dparams {
	my $self   = shift;
	my $source = $self->param('source') // 'syslog';
	my $mins   = $self->param('go_back_minutes');
	$mins = 1440 unless defined $mins && $mins =~ /^[0-9]+$/;

	my @range;
	for my $bound (qw( start end )) {
		my $val = $self->param($bound);
		push( @range, ( $bound => $val ) ) if defined $val && $val ne '';
	}

	return ( $source, $mins, @range );
} ## end sub _dparams

# Render whatever $code->($reader) returns as JSON, turning a reader die (bad
# source/column, unreachable database) into a 400 with the message, and a
# missing [allani] into a 400 rather than a 500. The shared die-to-400 logic
# lives in the render_json_or_400 helper in Lilith::Web.
#
# The reader is passed to $code rather than fetched inside it, so the
# not-configured check happens once, here, ahead of every endpoint.
#
# Args:
#
#   - $code :: code ref taking the Lilith::Allani reader and returning
#     something JSON encodable.
#
# Returns: nothing meaningful; renders the JSON response -- $code's return
# value on success, { error => 'Allani is not configured' } with a 400 when
# there is no [allani] block, or { error => $message } with a 400 when the
# reader died.
#
#     return $self->_ljson( sub { $_[0]->sources } );
sub _ljson {
	my ( $self, $code ) = @_;
	return $self->render( json => { error => 'Allani is not configured' }, status => 400 )
		unless $self->allani_enabled;
	return $self->render_json_or_400( $code, $self->allani );
}

1;
