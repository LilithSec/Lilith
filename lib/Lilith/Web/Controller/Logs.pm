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

=head2 filter_values

C<GET /api/logs/values?source=&column=> -- what a filter field's dropdown
offers: the most common values of that column over the window the search itself
covers (C<go_back_minutes>, or an explicit C<start>/C<end>), most common first,
as C<< { source, column, values => [ { value, count }, ... ] } >>. The /logs
counterpart of C</api/search/values>.

The column is not vetted here: the reader dies on one the source cannot be
grouped by, which C<render_json_or_400> turns into a 400 -- so a filter field
whose column has no value list simply offers nothing and stays free text.

=cut

sub filter_values {
	my $self = shift;

	return $self->render_error('Allani is not configured') unless $self->allani_enabled;

	my $source = $self->param('source') // 'syslog';
	my $column = $self->param('column');

	my $go_back_minutes = $self->param('go_back_minutes') // '';
	$go_back_minutes = 1440 unless $go_back_minutes =~ /^[0-9]+$/;

	# only passed on if given, the reader preferring these over go_back_minutes
	my @range = map { $_ => $self->param($_) } grep { ( $self->param($_) // '' ) ne '' } qw( start end );

	return $self->render_json_or_400(
		sub {
			my $rows = $self->allani->top(
				source          => $source,
				column          => $column,
				go_back_minutes => $go_back_minutes,
				limit           => $VALUE_SUGGESTION_LIMIT,
				@range,
			);
			return { source => $source, column => $column, values => $rows };
		}
	);
} ## end sub filter_values

1;
