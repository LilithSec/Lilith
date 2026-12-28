package Lilith::Role::Search;

use 5.006;
use strict;
use warnings;
use JSON           ();
use POSIX          qw( strftime );
use Lilith::Schema ();
use Lilith::DBUtil qw( filter_values local_networks_frag parse_comparison parse_db_timestamp );

# last, so that nothing imported above is taken for a method
use Role::Tiny;

=head1 NAME

Lilith::Role::Search - the part of L<Lilith> for searching the alert tables.

=head1 DESCRIPTION

These are methods of L<Lilith>, kept here to keep them together. This is not for
use by itself.

=head1 METHODS

=head2 search

Searches the specified table and returns an array of found rows. This is a wrapper around
Lilith::Schema. If you are looking for something more complex, read L<DBIx::Class>,
L<SQL::Abstract::Classic>, and L<Lilith::Schema>.

    - table :: 'suricata', 'cape', 'sagan', or 'baphomet' depending on the
               desired table to use. Will die if something other is specified.
               The table name used is based on what was passed to new(if not
               the default).
      Default :: suricata

    - go_back_minutes :: How far back to search in minutes.
      Default :: 1440

    - no_time :: If true, apply no time window at all, ignoring both
                 go_back_minutes and start/end. Meant for lookups by id,
                 where the row may be arbitrarily old or (for cape) have
                 a NULL stop.
      Default :: undef

    - limit :: Limit on how many to return.
      Default :: undef

    - offset :: Offset for when using limit.
      Default :: undef

    - order_by :: Column to order by. Must be a column of the table being
                  searched or it will die.
      Default :: timestamp
      Cape Default :: id

Search items for columns the table being searched does not have are silently
ignored, so suricata-shaped filters like sid or port do not error a cape or
baphomet search.

A row with nothing in the column counts as not being any given value, so a
negated item keeps it. The examples below leave out the "or ... is null" that
does this.

    - order_dir :: Direction to order.
      Default :: ASC

The filters below are all listed in C<%Lilith::search_filters>, along with the
kind each is. Each may be given one value or an array of them. Other than for
the string items and subjects, a value may also be a comma separated list.

Below are the address items. A '!' prefix negates one, but unlike the string
items a '%' does not make it a LIKE: these columns are inet, which LIKE does
not apply to, so a '%' is matched as part of the value.

    - src_ip
    - dest_ip
    - subbed_from_ip

    # will become "and src_ip = '192.168.1.2'"
    src_ip => '192.168.1.2',

Below are a list of numeric items. Plain numbers are ORed together. Ones
prefixed with '!', which negates, or with <, <=, >, or >= are each ANDed, so
two of the latter make a range. Only malscore may have a decimal part.

    - src_port
    - dest_port
    - gid
    - sid
    - rev
    - id
    - size
    - malscore
    - task

    # will become "and src_port in ( '22', '80' )"
    src_port => ['22', '80'],

    # will become "and src_port >= '1000' and src_port < '2000' and src_port != '1512'"
    src_port => '>=1000,<2000,!1512',

Below are a list of string items. A '!' prefix negates one and a '%' makes it
a LIKE.

    - host
    - instance_host
    - instance
    - class
    - signature
    - app_proto
    - proto
    - in_iface
    - event_id
    - md5
    - sha1
    - sha256
    - url
    - url_hostname
    - slug
    - pkg
    - subbed_from_host
    - event_type
    - target
    - username

    # will become "and host = 'foo.bar'"
    host => 'foo.bar',

    # will become "and class != 'foo'"
    class => '!foo',

    # will become "and instance like '%foo'"
    instance => '%foo',

    # will become "and instance not like '%foo'"
    instance => '!%foo',

Several values for a string or address item read as "any of these, none of
those": positive items are ORed together while negated items are ANDed.

    # will become "and class in ( 'foo', 'bar' )"
    class => ['foo', 'bar'],

    # will become "and ( class in ( 'foo', 'bar' ) or class like 'derp%' )"
    class => ['foo', 'bar', 'derp%'],

    # will become "and class != 'foo' and class not like 'derp%'"
    class => ['!foo', '!derp%'],

    # will become "and ( instance like 'nibbles0%' or instance = 'inari-pie' )"
    instance => ['nibbles0%', 'inari-pie'],

Below are complex items.

    - ip
    - port

Each matches either the source or destination column. A plain value is
ORed across the two columns; a '!'-negated value is ANDed (so it must be
absent from both sides). port additionally accepts the numeric comparison
operators (<, <=, >, >=). Positive items are ORed together and negated items
are ANDed.

    # will become "and ( src_ip = '192.168.1.2' or dest_ip = '192.168.1.2' )"
    ip => '192.168.1.2'

    # will become "and ( src_ip != '192.168.1.2' and dest_ip != '192.168.1.2' )"
    ip => '!192.168.1.2'

    # will become "and ( src_port = '22' or dest_port = '22' )"
    port => '22'

    # will become "and ( src_port != '22' and dest_port != '22' )"
    port => '!22'

    # will become "and ( src_port = '22' or dest_port = '22'
    #                    or src_port = '80' or dest_port = '80' )"
    port => '22,80'

Next are the locality filters, which read the alert's own addresses against
the deployment's C<local_networks> CIDR list (the web layer passes the
config's; with none given, the unroutable ranges stand in):

    - src_locality / dest_locality :: which side of your own networks that
      end sits on, 'internal' or 'external' -- the search-filter form of the
      dashboard dimensions of the same names, by the same list. '!' negates;
      anything else dies. An alert naming no address on that end is neither,
      so only the negations match it.

    # alerts whose destination is one of your own machines
    dest_locality => 'internal',

Below are the Shodan enrichment filters, for the suricata, sagan, and baphomet
tables (cape is skipped -- its addresses describe the submitter). Each filters
on what the C<shodan_cache> table holds for that end of the alert, the same data
the results badges and the dashboard's enrichment
dimensions read, and like the dimensions they match whatever the cache
currently holds -- running C<lilith shodan_cache> on a timer is what keeps
that current. An end with no cached entry never matches a positive filter.

    - shodan_src_tag / shodan_dest_tag :: Shodan's tags for the host. A '!'
      prefix negates; positives read "any of these", negations "none of
      those". No LIKE.
    - shodan_src_known / shodan_dest_known :: the cache state for the host,
      one of 'known' (crawled and on Shodan), 'unknown' (crawled, nothing
      there), or 'unchecked' (never looked up). '!' negates; anything else
      dies.
    - shodan_src_cvss / shodan_dest_cvss :: the worst CVSS of the host's
      CVEs, with the CVEDB cache standing in where Shodan sent no scores --
      the same value the results badges color by. Takes the numeric
      comparison operators; several terms AND together.

    # alerts whose source is tagged tor or vpn
    shodan_src_tag => [ 'tor', 'vpn' ],

    # alerts whose source has a critical CVE
    shodan_src_cvss => ['>=9'],

    # alerts against destinations Shodan has never crawled
    shodan_dest_known => 'unchecked',

Last are the rule CVE filters, for suricata only (elsewhere they are skipped
like any other filter naming a column the table lacks):

    - cve :: the CVE ids the rule that fired names, from the cves generated
      column. Values are normalized before matching, so
      'cve_2021_44228' finds what 'CVE-2021-44228' does; anything that does
      not normalize to an id dies. '!' negates, and a rule naming no ids
      counts as not naming any given one.

    # alerts whose rule names Log4Shell
    cve => 'CVE-2021-44228',

    - shodan_src_cve_match / shodan_dest_cve_match :: where the rule's ids
      and that end's cached CVEs stand against each other -- the same four
      states as the dashboard dimensions of the same names, so a slice of
      either chart is answerable as a list of alerts. One filter per end
      because src and dest are the triggering packet's direction, not
      attacker and victim. One or more of 'matched' (the rule names a CVE
      that end is cached as vulnerable to), 'unmatched' (the rule names CVEs,
      the cached entry carries none of them), 'no-cve' (the rule names none),
      and 'unchecked' (the rule names CVEs, that end was never looked up).
      '!' negates; anything else dies.

    # the exploit-against-a-vulnerable-host alerts, whichever end it sits on
    shodan_src_cve_match  => 'matched',
    shodan_dest_cve_match => 'matched',

Next is the subjects filter, for baphomet only (elsewhere it is ignored, like
a filter naming a column the table lacks):

    - subjects :: subject vars, whole or by component. A value starting with
      C<{> is the whole set as JSON, matched structurally as jsonb -- exactly
      the key bucketing groups by. 'none' matches records with none.
      C<VAR=value> matches one var as extracted text ('%' for LIKE); a bare
      C<VAR> matches its presence. '!' negates the component forms, a record
      without the var counting as not matching. Components OR within a var
      and AND across vars, whole-set values OR against that, and negations
      AND. Anything else dies.

    # everything judged about this address, whatever else was a subject
    subjects => 'SRC=192.0.2.10',

    # this address as this user -- what a bucket's count drills in by
    subjects => [ 'SRC=192.0.2.10', 'USER=nobody' ],

Last is bucketing, for baphomet only (elsewhere it is ignored, like a filter
naming a column the table lacks):

    - bucket :: If true, rows sharing an instance, signature, and subject vars
      (the raw record's subject_vars -- values only, so the accumulating
      scores do not split a bucket) are compressed to the newest of them,
      which carries how many it stands for as an extra bucket_count key.
      Every other option composes unchanged, with order_by/limit/offset
      applying to the surviving rows, and bucket_count covering the whole
      searched window rather than the returned page.

    # one row per (instance, signature, subjects), newest last event first
    bucket => 1, order_by => 'timestamp', order_dir => 'DESC',

=cut

# Validate and normalize a search start/end time to a string to bind as a value
# and have the DB cast. One with no offset is a wall clock time in the timezone
# of the DB session. One that says exactly when it is -- it has an offset, is
# seconds since the epoch, or is relative to now -- is given in UTC instead.
# Accepts anything Time::Piece::Guess parses -- including a datetime-local
# 'YYYY-MM-DDTHH:MM' value. Dies on garbage. Plain function, not a method.
#
# Args:
#
#   - $label :: which bound is being parsed, used only in the error message.
#     'start' or 'end'.
#   - $str :: the time as the user wrote it. Anything Time::Piece::Guess
#     handles, e.g. '2026-08-05 13:00:00', '2026-08-05T13:00' from a
#     datetime-local input, '2026-08-05 13:00:00-05:00', or 'now-1h'.
#
# Returns: the time as a 'YYYY-MM-DD HH:MM:SS' string, with '+00' on the end when
# it is in UTC. Dies with '"$str" for $label is not a parseable time' when it
# cannot be read.
#
#     _parse_search_time( 'start', '2026-08-05T13:00' );
#     # '2026-08-05 13:00:00'
#
#     _parse_search_time( 'start', '2026-08-05 13:00:00-05:00' );
#     # '2026-08-05 18:00:00+00'
sub _parse_search_time {
	my ( $label, $str ) = @_;

	# a space ahead of the offset has it ignored
	( my $time = $str ) =~ s/\s+(?=[+-][0-9]{2}(?::?[0-9]{2})?$)//;

	my $t = parse_db_timestamp($time);
	die( '"' . $str . '" for ' . $label . " is not a parseable time\n" ) unless defined $t;

	my $has_offset = $time =~ /:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}(?::?[0-9]{2})?)$/;
	if ( $has_offset || $time =~ /^[0-9.]+$/ || $time =~ /^now/ ) {
		return strftime( '%Y-%m-%d %H:%M:%S+00', gmtime( $t->epoch ) );
	}

	return $t->strftime('%Y-%m-%d %H:%M:%S');
} ## end sub _parse_search_time

# Build the WHERE clauses for a text column filter, which may have been given
# one value or several. Several values read as "any of these, none of those":
# the positive ones are ORed together, so more values widen the search, while
# each negated one is ANDed, so it removes rows regardless of what else
# matched. Plain function, not a method.
#
# Args:
#
#   - $column :: the column to filter on, e.g. 'instance' or 'classification'.
#     Used as the key of every clause returned, so it must be a real column of
#     the table being searched -- the caller checks that.
#
#   - $values :: the value or values as the user wrote them, either a scalar
#     ('nibbles0%') or an array ref ( [ 'nibbles0%', '!inari-pie' ] ). A leading
#     '!' negates the value it is on. undef and empty string values are skipped,
#     so a blank field adds nothing rather than matching nothing.
#
#   - $allow_like :: whether a value containing '%' is a LIKE rather than a
#     literal. False for inet columns, which LIKE does not apply to.
#
# Returns: the clauses as a list, ready to push onto the '-and' of the search
# hash. Empty when every value was blank. At most one clause covers all the
# positive values -- an '=', an '-in', or an '-or' of those with the LIKEs --
# followed by one clause per negated value.
#
#     push( @{ $search->{'-and'} }, _string_filter_clauses( 'instance', [ 'nibbles0%', 'inari-pie' ], 1 ) );
#     # ( { instance => { '-or' => ... } } ), i.e.
#     # "and ( instance = 'inari-pie' or instance like 'nibbles0%' )"
sub _string_filter_clauses {
	my ( $column, $values, $allow_like ) = @_;

	my @values = ref($values) eq 'ARRAY' ? @{$values} : ($values);

	my @in;          # plain positives, which collapse into one '=' or '-in'
	my @positive;    # positives needing an operator of their own, i.e. the LIKEs
	my @negative;

	foreach my $value (@values) {
		next if !defined($value) || $value eq '';

		if ( $value =~ s/^\!// ) {
			my $operator = ( $allow_like && $value =~ /\%/ ) ? '-not_like' : '!=';

			# the undef is an "or is null", as a comparison to NULL is never true
			push( @negative, [ { $operator => $value }, undef ] );
		} elsif ( $allow_like && $value =~ /\%/ ) {
			push( @positive, { 'like' => $value } );
		} else {
			push( @in, $value );
		}
	} ## end foreach my $value (@values)

	if ( defined( $in[0] ) && !defined( $in[1] ) ) {
		unshift( @positive, { '=' => $in[0] } );
	} elsif ( defined( $in[1] ) ) {
		unshift( @positive, { '-in' => \@in } );
	}

	my @clauses;
	if ( defined( $positive[0] ) && !defined( $positive[1] ) ) {
		push( @clauses, { $column => $positive[0] } );
	} elsif ( defined( $positive[1] ) ) {
		push(
			@clauses,
			{
				'-or' => [
					map {
						{ $column => $_ }
					} @positive
				]
			}
		);
	} ## end elsif ( defined( $positive[1] ) )
	foreach my $item (@negative) {
		push( @clauses, { $column => $item } );
	}

	return @clauses;
} ## end sub _string_filter_clauses

# Turn a fixed-vocabulary filter's values into search clauses, the assembly the
# known and cve_match filters share: strip a leading '!' as negation, die on a
# value outside the vocabulary, OR the positives together (a single one stays a
# bare clause), and AND each negation in as the complement of its clause. Plain
# function, not a method.
#
# Args:
#
#   - $filter_name :: the filter as the caller names it, e.g.
#     'shodan_src_known'; used in the death.
#   - $values :: array ref of the submitted values, already through
#     filter_values.
#   - $sql_for :: hash ref mapping each vocabulary word to the SQL boolean
#     implementing it.
#   - $allowed :: the vocabulary as prose for the death, e.g. 'known, unknown,
#     or unchecked'.
#
# Returns: the clauses as a list, ready to push onto the search's -and --
# literal-SQL refs, plus a -or hash when several positives were given. Empty
# when $values is. Dies naming the filter and the vocabulary for a value
# outside it.
#
# A negation keeps a row its word comes out as NULL for, such as one with no
# address to be on either side of local_networks.
#
#     push( @clauses, _vocab_clauses( 'shodan_src_known', \@values,
#         \%known_sql, 'known, unknown, or unchecked' ) );
sub _vocab_clauses {
	my ( $filter_name, $values, $sql_for, $allowed ) = @_;

	my ( @positive, @negative );
	for my $value ( @{$values} ) {
		my $negated = $value =~ s/^\!//;
		if ( !$sql_for->{$value} ) {
			die( '"' . $value . '" for ' . $filter_name . ' is not one of ' . $allowed );
		}
		if   ($negated) { push( @negative, $value ); }
		else            { push( @positive, $value ); }
	}

	my @clauses;
	if ( @positive == 1 ) {
		push( @clauses, \[ $sql_for->{ $positive[0] } ] );
	} elsif (@positive) {
		push( @clauses, { '-or' => [ map { \[ $sql_for->{$_} ] } @positive ] } );
	}
	push( @clauses, map { \[ 'not coalesce(' . $sql_for->{$_} . ', false)' ] } @negative );
	return @clauses;
} ## end sub _vocab_clauses

sub search {
	my ( $self, %opts ) = @_;

	if ( defined( $opts{table} ) ) {
		$self->_validate_table( $opts{table} );
	} else {
		$opts{table} = 'suricata';
	}
	my $table = $Lilith::alert_table_for{ $opts{table} }{source};

	if ( !defined( $opts{order_by} ) ) {
		$opts{order_by} = $opts{table} eq 'cape' ? 'id' : 'timestamp';
	}

	# the columns the selected table really has; used to vet order_by and to
	# skip filters on columns the table lacks, such as the web UI's
	# suricata-shaped filters reaching a cape or baphomet search, which would
	# otherwise die with a "column does not exist" error
	my %table_has_column = map { $_ => 1 } ( @{ $Lilith::alert_columns{ $opts{table} } }, qw(id escalations auto_escalated) );

	# order_by is concatenated into the ORDER BY clause below, so it must be
	# checked against the table's real column names rather than passed through
	if ( !$table_has_column{ $opts{order_by} } ) {
		die( '"' . $opts{order_by} . '" for order_by is not a column of the ' . $opts{table} . ' table' );
	}

	if ( !defined( $opts{go_back_minutes} ) ) {
		$opts{go_back_minutes} = '1440';
	} else {
		if ( $opts{go_back_minutes} !~ /^[0-9]+$/ ) {
			die( '"' . $opts{go_back_minutes} . '" for go_back_minutes is not numeric' );
		}
	}

	if ( defined( $opts{order_dir} ) && $opts{order_dir} ne 'ASC' && $opts{order_dir} ne 'DESC' ) {
		die( '"' . $opts{order_dir} . '" for order_dir must by either ASC or DESC' );
	} elsif ( !defined( $opts{order_dir} ) ) {
		$opts{order_dir} = 'ASC';
	}

	my $go_back_column = $Lilith::alert_table_for{ $opts{table} }{time_column};

	# Every filter given becomes a array ref of its values and a blank one is
	# dropped, so nothing below has to care how it was passed. A signature or the
	# JSON of subjects may have commas of its own, so those kinds are not split.
	foreach my $name ( keys(%Lilith::search_filters) ) {
		my @values = filter_values( $opts{$name} );
		if ( $Lilith::search_filters{$name} ne 'string' && $Lilith::search_filters{$name} ne 'subjects' ) {
			@values = grep { $_ ne '' } map { split( /\s*,\s*/, $_ ) } @values;
		}
		if (@values) {
			$opts{$name} = \@values;
		} else {
			delete( $opts{$name} );
		}
	} ## end foreach my $name ( keys(%Lilith::search_filters) )

	# On the shared connection rather than one of its own.
	#
	# unsafe keeps DBIx::Class from putting its own error handler on it, and with
	# out disable_sth_caching every different search would leave a prepared statement
	# behind on it. A failure is died of, so DBI need not print it as well, which is
	# back to normal the next time the handle is asked for.
	my $schema = Lilith::Schema->connect(
		sub {
			my $dbh = $self->_escalation_dbh;
			$dbh->{PrintError} = 0;
			return $dbh;
		},
		{ unsafe => 1, disable_sth_caching => 1 }
	);

	# Time window on the type's time column. An explicit start and/or end (any
	# Time::Piece::Guess-parseable time, e.g. a datetime-local value) gives a
	# bounded range, bound as values and, with no offset, read in the DB session's
	# timezone (server-local); with neither, fall back to the now-relative
	# go_back_minutes.
	my %time_cond;
	if ( defined( $opts{start} ) && $opts{start} ne '' ) {
		$time_cond{'>='} = _parse_search_time( 'start', $opts{start} );
	}
	if ( defined( $opts{end} ) && $opts{end} ne '' ) {
		$time_cond{'<='} = _parse_search_time( 'end', $opts{end} );
	}

	my $search;
	if ( $opts{no_time} ) {

		# no time window at all; used for lookups by id, where the row wanted
		# may be arbitrarily old or (for cape) have a NULL stop
		$search = {};
	} elsif (%time_cond) {
		$search = { $go_back_column => \%time_cond };
	} else {
		my $go_back_time = 'CURRENT_TIMESTAMP - interval \'' . $opts{go_back_minutes} . ' minutes\'';
		$search = { $go_back_column => { '>=', \$go_back_time } };
	}

	#
	# add address and string items
	#

	foreach my $name ( sort( keys(%Lilith::search_filters) ) ) {
		my $type   = $Lilith::search_filters{$name};
		my $column = $name eq 'class' ? 'classification' : $name;
		next if !defined( $opts{$name} ) || !$table_has_column{$column};
		next if $type ne 'address' && $type ne 'string';

		# LIKE does not apply to inet columns, so for those a '%' is matched as
		# part of the value
		push( @{ $search->{'-and'} }, _string_filter_clauses( $column, $opts{$name}, $type eq 'string' ) );
	} ## end foreach my $name ( sort( keys(%Lilith::search_filters) ...))

	#
	# add numeric items
	#

	foreach my $item ( grep { $Lilith::search_filters{$_} eq 'number' } sort( keys(%Lilith::search_filters) ) ) {
		if ( defined( $opts{$item} ) && $table_has_column{$item} ) {
			# process each item
			my @equals;    # plain numbers, any one of which will do
			my @found;     # everything else, all of which have to hold
			foreach my $arg ( @{ $opts{$item} } ) {
				next if $arg !~ /\S/;

				# malscore is the one column of these that is not a integer
				my ( $equality, $number ) = parse_comparison( $arg, $item eq 'malscore' )
					or die( '"' . $arg . '" does not appear to be a valid item for a numeric search for the ' . $item );

				if ( $equality eq '=' ) {
					push( @equals, $number );
				} else {

					# the undef is an "or is null", as a comparison to NULL is never true
					push( @found, $equality eq '!=' ? [ { '!=' => $number }, undef ] : { $equality => $number } );
				}
			} ## end foreach my $arg ( @{ $opts{$item} } )
			if (@equals) {
				unshift( @found, @equals > 1 ? { '-in' => \@equals } : { '=' => $equals[0] } );
			}
			if ( defined( $found[0] ) && !defined( $found[1] ) ) {
				$search->{$item} = $found[0];
			} elsif ( defined( $found[0] ) && defined( $found[1] ) ) {
				# The terms must be spread as separate elements after '-and'; a
				# single nested arrayref ( [ '-and' => \@found ] ) is instead ORed
				# by SQL::Abstract, so e.g. "!22, !443" became "!= 22 OR != 443",
				# which is true for every row and filtered nothing.
				$search->{$item} = [ '-and' => @found ];
			}
		} ## end if ( defined( $opts{$item} ) && $table_has_column...)
	} ## end foreach my $item ( grep { $Lilith::search_filters{$_} eq...})

	#
	# more complex items
	#

	if ( defined( $opts{ip} ) && $table_has_column{src_ip} && $table_has_column{dest_ip} ) {

		# Positive addresses are ORed across src/dest and across items; a
		# '!'-negated address must be absent on BOTH sides, so it becomes an
		# AND ( src != X AND dest != X ) and each is ANDed into the query. A
		# side with no address is one it is absent from, hence the undefs, each
		# being an "or is null".
		my @positive;
		my @negative;
		foreach my $token ( @{ $opts{ip} } ) {
			if ( $token =~ s/^\!// ) {
				push( @negative,
					{ '-and' => [ { src_ip => [ { '!=' => $token }, undef ] }, { dest_ip => [ { '!=' => $token }, undef ] } ] }
				);
			} else {
				push( @positive, { src_ip => { '=' => $token } }, { dest_ip => { '=' => $token } } );
			}
		}

		if ( @positive || @negative ) {
			if ( !defined( $search->{'-and'} ) ) {
				$search->{'-and'} = [];
			}
			push( @{ $search->{'-and'} }, { '-or' => \@positive } ) if @positive;
			push( @{ $search->{'-and'} }, @negative );
		}
	} ## end if ( defined( $opts{ip} ) && $table_has_column...)

	if ( defined( $opts{port} ) && $table_has_column{src_port} && $table_has_column{dest_port} ) {

		# Positive ports are ORed across src/dest and across items; a negated
		# port must be absent on BOTH sides, so it becomes an AND
		# ( src != 22 AND dest != 22 ) and each is ANDed into the query. As with
		# ip above, a side with no port, such as for ICMP, does not have it.
		my @positive;
		my @negative;
		foreach my $token ( @{ $opts{port} } ) {
			next if $token !~ /\S/;

			my ( $equality, $number ) = parse_comparison($token)
				or die( '"' . $token . '" does not appear to be a valid item for a port search' );

			if ( $equality eq '!=' ) {
				push(
					@negative,
					{
						'-and' => [
							{ src_port  => [ { $equality => $number }, undef ] },
							{ dest_port => [ { $equality => $number }, undef ] }
						]
					}
				);
			} else {
				push( @positive, { src_port => { $equality => $number } }, { dest_port => { $equality => $number } } );
			}
		} ## end foreach my $token ( @{ $opts{port} } )

		if ( @positive || @negative ) {
			if ( !defined( $search->{'-and'} ) ) {
				$search->{'-and'} = [];
			}
			push( @{ $search->{'-and'} }, { '-or' => \@positive } ) if @positive;
			push( @{ $search->{'-and'} }, @negative );
		}
	} ## end if ( defined( $opts{port} ) && $table_has_column...)

	# subjects, as the POD above lays out. The whole-set form is jsonb
	# equality on raw->'subject_vars' -- exactly the key bucketing partitions
	# by, which is what makes a bucket's count clickable -- and is checked to
	# be JSON here so a typo dies with the reason rather than a DB error.
	# 'none' is IS NULL, since the subject-less key is SQL NULL and no
	# equality would find it. The component forms compare through ->> text
	# extraction (var name and value both bound), which stringifies whatever
	# shape the var holds; presence uses jsonb_exists() rather than jsonb's
	# ? operator, which DBD::Pg would read as a placeholder. Negations use
	# IS DISTINCT FROM / coalesce so a record without the var matches them.
	#
	# Positive components group by var: OR within a var (a record's SRC is
	# only ever one thing), AND across vars (a record holds several at once,
	# which is what a multi-var bucket's drill-down needs). The whole-set
	# forms OR against that conjunction, so 'none' beside a component reads
	# as "or subject-less" rather than an always-empty AND.
	if ( defined( $opts{subjects} ) && $opts{table} eq 'baphomet' ) {
		my ( @subject_whole, %subject_var, @subject_not );
		foreach my $value ( filter_values( $opts{subjects} ) ) {
			if ( $value eq 'none' ) {
				push( @subject_whole, \"raw->'subject_vars' is null" );
			} elsif ( $value =~ /^[\{\[]/ || $value eq 'null' ) {
				die( '"' . $value . '" for subjects is not valid JSON' )
					unless eval { JSON->new->allow_nonref->decode($value); 1 };
				push( @subject_whole, \[ "raw->'subject_vars' = ?::jsonb", $value ] );
			} elsif ( $value =~ /^(\!?)(\w+)=(.*)$/s ) {
				my ( $negated, $var, $val ) = ( $1, $2, $3 );
				my $like = index( $val, '%' ) >= 0;
				if ($negated) {
					push( @subject_not,
						$like
						? \[ "not coalesce(raw->'subject_vars'->>? LIKE ?, false)", $var, $val ]
						: \[ "raw->'subject_vars'->>? IS DISTINCT FROM ?",          $var, $val ] );
				} else {
					push(
						@{ $subject_var{$var} },
						$like
						? \[ "raw->'subject_vars'->>? LIKE ?", $var, $val ]
						: \[ "raw->'subject_vars'->>? = ?",    $var, $val ]
					);
				}
			} elsif ( $value =~ /^(\!?)(\w+)$/ ) {
				my ( $negated, $var ) = ( $1, $2 );
				if ($negated) {
					push( @subject_not, \[ "not coalesce(jsonb_exists(raw->'subject_vars', ?), false)", $var ] );
				} else {
					push( @{ $subject_var{$var} }, \[ "jsonb_exists(raw->'subject_vars', ?)", $var ] );
				}
			} else {
				die( '"' . $value . '" for subjects is not JSON, \'none\', VAR=value, or VAR' );
			}
		} ## end foreach my $value ( filter_values( $opts{subjects...}))

		my @var_groups = map { @{ $subject_var{$_} } > 1 ? { '-or' => $subject_var{$_} } : $subject_var{$_}[0] }
			sort keys %subject_var;

		if ( @subject_whole || @var_groups ) {
			my @alternatives = @subject_whole;
			push( @alternatives, ( @var_groups > 1 ) ? { '-and' => \@var_groups } : $var_groups[0] )
				if @var_groups;

			$search->{'-and'} = [] if !defined( $search->{'-and'} );
			push( @{ $search->{'-and'} }, ( @alternatives > 1 ) ? { '-or' => \@alternatives } : $alternatives[0] );
		}
		if (@subject_not) {
			$search->{'-and'} = [] if !defined( $search->{'-and'} );
			push( @{ $search->{'-and'} }, @subject_not );
		}
	} ## end if ( defined( $opts{subjects} ) && $opts{table...})

	# src_locality / dest_locality, as the POD above lays out: which side of
	# the deployment's own networks the end sits on, per the caller's
	# local_networks list (with none, the unroutable ranges -- see
	# Lilith::DBUtil::local_networks_frag, which the dashboard dimensions
	# share). Fixed vocabulary; anything else dies rather than silently
	# matching nothing. An alert naming no address on that end matches
	# neither, so external is null-guarded rather than a bare negation.
	for my $side (qw(src dest)) {
		my $locality_filter = $side . '_locality';
		my $ip_column       = $side . '_ip';
		next unless defined( $opts{$locality_filter} ) && $table_has_column{$ip_column};

		my @locality_values = filter_values( $opts{$locality_filter} );
		next unless @locality_values;

		my $inside       = local_networks_frag( 'me.' . $ip_column, $opts{local_networks} );
		my %locality_sql = (
			internal => $inside,
			external => '(me.' . $ip_column . ' is not null and not (' . $inside . '))',
		);

		$search->{'-and'} = [] if !defined( $search->{'-and'} );
		push(
			@{ $search->{'-and'} },
			_vocab_clauses( $locality_filter, \@locality_values, \%locality_sql, 'internal or external' )
		);
	} ## end for my $side (qw(src dest))

	#
	# Shodan enrichment filters
	#

	# These filter on what the shodan_cache table says about an alert's ends
	# rather than on the alert itself, each as an EXISTS against the end's
	# address -- the search-filter form of the dashboard's enrichment
	# dimensions, and like them they match whatever the cache currently holds,
	# with no freshness gate of their own: the cache prunes itself on every
	# write, and the `lilith shodan_cache` timer is what keeps it current.
	# cape is skipped for the same reason Lilith::Stats offers it no
	# enrichment dimensions: a detonation's addresses describe the submitter.
	if ( $Lilith::alert_table_for{ $opts{table} }{shodan} ) {
		# DBIx::Class reads an array ref as [ $type, $value ], so an array being
		# bound as a value has to be put in one of those. The cast already says what
		# type it is, hence the {}.
		my @shodan_clauses;
		my $shodan_max_cvss;

		for my $side (qw(src dest)) {
			my $ip_column = $side . '_ip';
			next unless $table_has_column{$ip_column};

			# tag: which of Shodan's tags the end's entry carries. The
			# positives are one overlap test, so they read "any of these";
			# the negations are one NOT of the same, "none of those".
			my @tag_values = filter_values( $opts{ 'shodan_' . $side . '_tag' } );
			if (@tag_values) {
				my ( @tag_positive, @tag_negative );
				for my $value (@tag_values) {
					if ( $value =~ s/^\!// ) { push( @tag_negative, $value ) if $value ne ''; }
					else                     { push( @tag_positive, $value ); }
				}
				my $tag_exists
					= 'exists (select 1 from shodan_cache where shodan_cache.ip = me.'
					. $ip_column
					. ' and shodan_cache.tags && ?::varchar[])';
				push( @shodan_clauses, \[ $tag_exists, [ {}, \@tag_positive ] ] )
					if @tag_positive;
				push( @shodan_clauses, \[ 'not ' . $tag_exists, [ {}, \@tag_negative ] ] )
					if @tag_negative;
			} ## end if (@tag_values)

			# known: what state the cache is in for the end. 'known' is
			# crawled and on Shodan, 'unknown' is crawled with nothing there,
			# 'unchecked' is never looked up -- the same three states the
			# dashboard's known dimension buckets by. Positives are ORed,
			# negations ANDed as complements, and anything else dies rather
			# than silently matching nothing.
			my %known_sql = (
				known => 'exists (select 1 from shodan_cache where shodan_cache.ip = me.'
					. $ip_column
					. ' and shodan_cache.found)',
				unknown => 'exists (select 1 from shodan_cache where shodan_cache.ip = me.'
					. $ip_column
					. ' and not shodan_cache.found)',
				unchecked => 'not exists (select 1 from shodan_cache where shodan_cache.ip = me.'
					. $ip_column . ')',
			);
			my @known_values = filter_values( $opts{ 'shodan_' . $side . '_known' } );
			push(
				@shodan_clauses,
				_vocab_clauses(
					'shodan_' . $side . '_known',
					\@known_values, \%known_sql, 'known, unknown, or unchecked'
				)
			) if @known_values;

			# cvss: comparisons against the worst score of the end's CVEs,
			# the CVEDB cache standing in where Shodan sent no scores -- the
			# same expression the results badges color by, so the filter
			# matches what the badge shows. The terms AND together inside one
			# row test, the same as the other numeric filters, so '>=7, <9'
			# reads "worst is in the High band". An end with no cache row
			# never matches.
			my @cvss_values = filter_values( $opts{ 'shodan_' . $side . '_cvss' } );
			if (@cvss_values) {
				$shodan_max_cvss = $self->_shodan_max_cvss_expr
					if !defined($shodan_max_cvss);

				my ( @cvss_terms, @cvss_binds );
				for my $value (@cvss_values) {
					my ( $equality, $number ) = parse_comparison( $value, 1 )
						or die( '"'
							. $value
							. '" does not appear to be a valid item for a numeric search for shodan_'
							. $side
							. '_cvss' );
					push( @cvss_terms, '(' . $shodan_max_cvss . ') ' . $equality . ' ?' );
					push( @cvss_binds, $number );
				} ## end for my $value (@cvss_values)

				push(
					@shodan_clauses,
					\[
						'exists (select 1 from shodan_cache where shodan_cache.ip = me.'
							. $ip_column . ' and '
							. join( ' and ', @cvss_terms ) . ')',
						@cvss_binds
					]
				);
			} ## end if (@cvss_values)
		} ## end for my $side (qw(src dest))

		if (@shodan_clauses) {
			$search->{'-and'} = [] if !defined( $search->{'-and'} );
			push( @{ $search->{'-and'} }, @shodan_clauses );
		}
	} ## end if ( $Lilith::alert_table_for{ $opts{table} }{shodan...})

	# cve: the ids the rule that fired names, out of the cves generated column
	# -- schema version 16 and suricata only, any other table skipping it the
	# same way it skips filters on columns it lacks. Values are normalized to
	# the canonical form first, so 'cve_2021_44228' finds what 'CVE-2021-44228'
	# does, and anything that does not normalize to an id dies rather than
	# silently matching nothing. Positives are one overlap test; a negated id
	# must be absent, with a rule naming no ids at all counting as absent.
	if ( defined( $opts{cve} ) && $opts{table} eq 'suricata' ) {
		my @cve_values = filter_values( $opts{cve} );

		require Lilith::CVEDB;
		my ( @cve_positive, @cve_negative );
		for my $value (@cve_values) {
			my $negated = $value =~ s/^\!//;
			$value = uc($value);
			$value =~ tr/_/-/;
			$value = 'CVE-' . $value if $value =~ /^[0-9]{4}-[0-9]{4,}$/;
			die( '"' . $value . '" for cve is not a CVE id' ) unless Lilith::CVEDB::is_cve_id($value);
			if   ($negated) { push( @cve_negative, $value ); }
			else            { push( @cve_positive, $value ); }
		}

		if ( @cve_positive || @cve_negative ) {
			$search->{'-and'} = [] if !defined( $search->{'-and'} );
			push( @{ $search->{'-and'} }, \[ 'me.cves && ?::text[]', [ {}, \@cve_positive ] ] )
				if @cve_positive;

			# coalesce so a rule naming no ids at all counts as not naming it
			push( @{ $search->{'-and'} }, \[ 'not coalesce(me.cves && ?::text[], false)', [ {}, \@cve_negative ] ] )
				if @cve_negative;
		}
	} ## end if ( defined( $opts{cve} ) && $opts{table}...)

	# shodan_src_cve_match / shodan_dest_cve_match, as the POD above lays out.
	# Fixed vocabulary; anything else dies rather than silently matching
	# nothing. suricata only, like cve, and for the same reason.
	for my $side (qw(src dest)) {
		my $match_filter = 'shodan_' . $side . '_cve_match';
		next unless defined( $opts{$match_filter} ) && $opts{table} eq 'suricata';

		my @match_values = filter_values( $opts{$match_filter} );
		my $ip_column    = $side . '_ip';

		my $overlap_exists
			= 'exists (select 1 from shodan_cache where shodan_cache.ip = me.'
			. $ip_column
			. ' and me.cves && (shodan_cache.vulns)::text[])';
		my $row_exists = 'exists (select 1 from shodan_cache where shodan_cache.ip = me.' . $ip_column . ')';
		my %match_sql  = (
			'matched'   => $overlap_exists,
			'unmatched' => '(me.cves is not null and ' . $row_exists . ' and not ' . $overlap_exists . ')',
			'no-cve'    => 'me.cves is null',

			# the address null test keeps this the dimension's bucket: an
			# alert naming no address on this end is left out there, not
			# counted as never-looked-up
			'unchecked' => '(me.cves is not null and me.'
				. $ip_column
				. ' is not null and not '
				. $row_exists . ')',
		);

		my @match_clauses
			= _vocab_clauses( $match_filter, \@match_values, \%match_sql, 'matched, unmatched, no-cve, or unchecked' );
		next unless @match_clauses;

		$search->{'-and'} = [] if !defined( $search->{'-and'} );
		push( @{ $search->{'-and'} }, @match_clauses );
	} ## end for my $side (qw(src dest))

	my %result_attrs = (
		order_by     => $opts{order_by} . ' ' . $opts{order_dir},
		result_class => 'DBIx::Class::ResultClass::HashRefInflator',
	);
	$result_attrs{rows}   = $opts{limit}  if defined $opts{limit};
	$result_attrs{offset} = $opts{offset} if defined $opts{offset};

	# Bucketing, as the POD lays out: compress rows sharing an instance,
	# signature, and subject vars down to the newest of them. The key's third
	# leg is the raw record's subject_vars (jsonb equality) rather than
	# subject_vars_scores, whose accumulating scores would split every bucket
	# back into single rows. Window functions cannot sit in a WHERE, so the
	# filtered query becomes a subselect that numbers each bucket's rows newest
	# first and counts them, and the outer query keeps the number-one rows --
	# meaning ordering and limit/offset page the buckets, and bucket_count
	# covers the whole searched window rather than the returned page.
	if ( $opts{bucket} && $opts{table} eq 'baphomet' ) {
		my $partition = "partition by instance, signature, (raw->'subject_vars')";
		my $bucketed  = $schema->resultset($table)->search(
			$search,
			{
				# the AS aliases are real SQL, not just DBIC inflation names:
				# the outer query reads both columns off the subselect by name
				'+select' => [
					\"row_number() over ($partition order by timestamp DESC, id DESC) AS bucket_rn",
					\"count(*) over ($partition) AS bucket_count",
				],
				'+as' => [ 'bucket_rn', 'bucket_count' ],
			}
		);

		my @fetch_results = $schema->resultset($table)->search(
			\'bucket_rn = 1',
			{
				alias     => 'me',
				from      => [ { me => $bucketed->as_query } ],
				'+select' => ['bucket_count'],
				'+as'     => ['bucket_count'],
				%result_attrs,
			}
		)->all;

		return \@fetch_results;
	} ## end if ( $opts{bucket} && $opts{table} eq 'baphomet')

	my @fetch_results = $schema->resultset($table)->search( $search, \%result_attrs )->all;

	return \@fetch_results;
} ## end sub search

1;
