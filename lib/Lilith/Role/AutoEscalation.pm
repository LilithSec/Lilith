package Lilith::Role::AutoEscalation;

use 5.006;
use strict;
use warnings;
use JSON                 qw( to_json );
use Lilith::AutoEscalate ();

# last, so that nothing imported above is taken for a method
use Role::Tiny;

=head1 NAME

Lilith::Role::AutoEscalation - the part of L<Lilith> for auto escalation rules and running them.

=head1 DESCRIPTION

These are methods of L<Lilith>, kept here to keep them together. This is not for
use by itself.

=head1 METHODS

=head2 auto_escalations

Returns an array ref of every auto escalation rule, ordered by priority
then name, with each row's C<rule> decoded to a hash ref and C<tables>
to an array ref.

    my $rules = $lilith->auto_escalations;

=cut

sub auto_escalations {
	my ($self) = @_;

	my $dbh = $self->_escalation_dbh;

	my $rules
		= $dbh->selectall_arrayref( 'select * from auto_escalations order by priority asc, name asc;',
			{ Slice => {} } );
	foreach my $row ( @{$rules} ) {
		$row->{rule} = $self->_decode_jsonb_hash( $row->{rule} );
	}

	return $rules;
} ## end sub auto_escalations

=head2 auto_escalation_get

Fetches a single auto escalation rule by ID, with C<rule> decoded to a
hash ref and C<tables> to an array ref. Dies if the ID is not numeric or
no such rule exists.

    my $rule = $lilith->auto_escalation_get(3);

=cut

sub auto_escalation_get {
	my ( $self, $id ) = @_;

	if ( !defined($id) || $id !~ /^[0-9]+$/ ) {
		die('auto escalation id is required and must be numeric');
	}

	my $dbh = $self->_escalation_dbh;

	my $sth = $dbh->prepare('select * from auto_escalations where id = ?;');
	$sth->execute($id);

	my $row = $sth->fetchrow_hashref;
	if ( !$row ) {
		die( 'no auto escalation with the id "' . $id . '"' );
	}

	$row->{rule} = $self->_decode_jsonb_hash( $row->{rule} );

	return $row;
} ## end sub auto_escalation_get

=head2 auto_escalation_create

Creates a auto escalation rule and returns its ID. The rule is
validated by L<Lilith::AutoEscalate>'s check_rule and the tables must
all be known table types.

    my $id = $lilith->auto_escalation_create(
                                             name          => 'high-malscore',
                                             rule          => {
                                                 match   => { field => 'malscore', op => '>=', value => 8 },
                                                 actions => [ { escalate_to => ['soc-hook'] } ],
                                             },
                                             tables        => ['cape'],
                                             priority      => 50,
                                             stop_on_match => 1,
                                             description   => 'escalate nasty cape submissions',
                                             enabled       => 1,
                                            );

=cut

sub auto_escalation_create {
	my ( $self, %opts ) = @_;

	if ( !defined( $opts{name} ) || $opts{name} eq '' ) {
		die('"name" is required');
	}

	if ( ref( $opts{rule} ) ne 'HASH' ) {
		die('"rule" is required and must be a hash ref');
	}
	Lilith::AutoEscalate->check_rule( $opts{rule} );

	my $tables = $self->_auto_check_tables( $opts{tables} );

	my $priority = defined( $opts{priority} ) ? $opts{priority} : 100;
	if ( $priority !~ /^-?[0-9]+$/ ) {
		die('"priority" must be an integer');
	}

	my $enabled = ( !defined( $opts{enabled} ) || $opts{enabled} ) ? 1 : 0;
	my $stop    = $opts{stop_on_match}                             ? 1 : 0;

	my $dbh = $self->_escalation_dbh;

	my $sth
		= $dbh->prepare(
			  'insert into auto_escalations ( name, enabled, priority, tables, rule, stop_on_match, description )'
			. ' VALUES ( ?, ?, ?, ?::varchar[], ?, ?, ? ) RETURNING id;' );
	$sth->execute( $opts{name}, $enabled, $priority, $tables, to_json( $opts{rule} ), $stop, $opts{description} );

	my ($id) = $sth->fetchrow_array;

	return $id;
} ## end sub auto_escalation_create

=head2 auto_escalation_update

Updates a auto escalation rule. Any of name, rule, tables, priority,
stop_on_match, description, or enabled may be given; unspecified items
keep their current value. The resulting rule and tables are
revalidated.

    $lilith->auto_escalation_update(
                                    id      => 3,
                                    enabled => 0,
                                   );

=cut

sub auto_escalation_update {
	my ( $self, %opts ) = @_;

	my $existing = $self->auto_escalation_get( $opts{id} );

	my $name = defined( $opts{name} ) && $opts{name} ne '' ? $opts{name} : $existing->{name};
	my $rule = ref( $opts{rule} ) eq 'HASH'                ? $opts{rule} : $existing->{rule};
	Lilith::AutoEscalate->check_rule($rule);

	my $tables = exists( $opts{tables} ) ? $self->_auto_check_tables( $opts{tables} ) : $existing->{tables};

	my $priority = defined( $opts{priority} ) ? $opts{priority} : $existing->{priority};
	if ( $priority !~ /^-?[0-9]+$/ ) {
		die('"priority" must be an integer');
	}

	my $stop
		= exists( $opts{stop_on_match} ) ? ( $opts{stop_on_match} ? 1 : 0 ) : ( $existing->{stop_on_match} ? 1 : 0 );
	my $enabled     = exists( $opts{enabled} )     ? ( $opts{enabled} ? 1 : 0 ) : ( $existing->{enabled} ? 1 : 0 );
	my $description = exists( $opts{description} ) ? $opts{description}         : $existing->{description};

	my $dbh = $self->_escalation_dbh;

	my $sth
		= $dbh->prepare( 'update auto_escalations set name = ?, enabled = ?, priority = ?, tables = ?::varchar[],'
			. ' rule = ?, stop_on_match = ?, description = ?, updated = now() where id = ?;' );
	$sth->execute( $name, $enabled, $priority, $tables, to_json($rule), $stop, $description, $opts{id} );

	return 1;
} ## end sub auto_escalation_update

=head2 auto_escalation_delete

Deletes a auto escalation rule by ID.

    $lilith->auto_escalation_delete(3);

=cut

sub auto_escalation_delete {
	my ( $self, $id ) = @_;

	if ( !defined($id) || $id !~ /^[0-9]+$/ ) {
		die('auto escalation id is required and must be numeric');
	}

	my $dbh = $self->_escalation_dbh;

	my $sth = $dbh->prepare('delete from auto_escalations where id = ?;');
	$sth->execute($id);

	return 1;
} ## end sub auto_escalation_delete

=head2 auto_escalation_preview

Evaluates a single, possibly unsaved, rule against recent alerts and
returns which would match, B<without> escalating anything and B<without>
stamping any alert as considered. This backs the web UI's dry run: it
looks at all alerts in the window (not just ones auto_escalate has yet
to consider) so a rule can be tried against history.

The C<rule> is validated with L<Lilith::AutoEscalate>'s check_rule.
C<table> selects the alert table (default suricata), C<go_back_minutes>
the window (default 60), and C<limit> caps how many recent alerts are
fetched (default 500). Returns a hash ref with C<table>,
C<go_back_minutes>, C<scanned>, C<matched>, the resolved C<targets> and
any C<unknown_targets> the rule's actions name, and C<matches> (an array
ref of light weight per alert summaries).

    my $preview = $lilith->auto_escalation_preview(
                                                   rule            => $rule,
                                                   table           => 'cape',
                                                   go_back_minutes => 60,
                                                  );

=cut

sub auto_escalation_preview {
	my ( $self, %opts ) = @_;

	if ( ref( $opts{rule} ) ne 'HASH' ) {
		die('"rule" is required and must be a hash ref');
	}
	Lilith::AutoEscalate->check_rule( $opts{rule} );

	my $table = defined( $opts{table} ) ? $opts{table} : 'suricata';
	$self->_validate_table($table);

	my $minutes = defined( $opts{go_back_minutes} ) ? $opts{go_back_minutes} : 60;
	if ( $minutes !~ /^[0-9]+$/ ) {
		die( '"' . $minutes . '" for go_back_minutes is not numeric' );
	}

	my $limit = defined( $opts{limit} ) ? $opts{limit} : 500;
	if ( $limit !~ /^[0-9]+$/ ) {
		die('"limit" must be numeric');
	}

	# order_by is left to search(), whose per-table default is exactly the
	# newest-first column wanted here
	my $events = $self->search(
		table           => $table,
		go_back_minutes => $minutes,
		limit           => $limit,
		order_dir       => 'DESC',
	);

	my $matches = Lilith::AutoEscalate->evaluate(
		rules  => [ { id => 0, name => 'preview', priority => 0, stop_on_match => 0, rule => $opts{rule} } ],
		events => $events,
	);

	# resolve the rule's escalate_to tokens for display, flagging any that
	# do not name a known target
	my %target_id;
	my %target_name;
	foreach my $target ( @{ $self->escalation_targets } ) {
		$target_id{ $target->{name} } = $target->{id};
		$target_name{ $target->{id} } = $target->{name};
	}
	my @wanted;
	foreach my $action ( @{ $opts{rule}{actions} } ) {
		push( @wanted, @{ $action->{escalate_to} } );
	}
	my @targets;
	my @unknown;
	my %seen;
	foreach my $token (@wanted) {
		next if $seen{$token}++;
		if ( $token =~ /^[0-9]+$/ ) {
			defined( $target_name{$token} ) ? push( @targets, $token ) : push( @unknown, $token );
		} elsif ( defined( $target_id{$token} ) ) {
			push( @targets, $token );
		} else {
			push( @unknown, $token );
		}
	} ## end foreach my $token (@wanted)

	my @results;
	foreach my $match ( @{$matches} ) {
		my $event = $match->{event};
		push(
			@results,
			{
				id             => $event->{id},
				event_id       => $event->{event_id},
				timestamp      => $event->{ $Lilith::alert_table_for{$table}{time_column} },
				signature      => $event->{signature},
				classification => $event->{classification},
				src_ip         => $event->{src_ip},
				dest_ip        => $event->{dest_ip},
				malscore       => $event->{malscore},
			}
		);
	} ## end foreach my $match ( @{$matches} )

	return {
		table           => $table,
		go_back_minutes => $minutes + 0,
		scanned         => scalar( @{$events} ),
		matched         => scalar(@results),
		targets         => \@targets,
		unknown_targets => \@unknown,
		matches         => \@results,
	};
} ## end sub auto_escalation_preview

=head2 auto_escalate

Evaluates the enabled auto escalation rules against recently ingested
alerts and, for each match, escalates the alert to the rule's targets
via escalate(). Each scanned alert is stamped with a auto_escalated
time so it is not considered again, regardless of whether a rule
matched. One that matched is stamped once it has been escalated to
everything it is going to, so if a run dies, the next carries on from the
alert it died on. A send that failed is not retried.

Each action's note goes to the targets of that action. A target in more than one
action of a rule is escalated to once, going by the first of them. Without a note,
one naming the rule is used.

Only one run may be going at a time, held to by a PostgreSQL advisory
lock that goes away with the run. If there is already one, this does
nothing and returns undef. A dry run neither takes the lock nor minds it.

The C<tables> option is an array ref of the table types to process; when
omitted all four (suricata/sagan/cape/baphomet) are. baphomet is
scanned so a rule scoped to it can fire, but is not in the rule-tables default,
so a rule that names no tables never escalates baphomet.
C<go_back_minutes> bounds how far back to look for alerts that have not
yet been considered (default 5). With C<dry_run> set, no escalation is
sent and nothing is stamped; the returned summary shows what would have
happened. C<requested_by> is prefixed onto the rule name when recording
each escalation (default "auto").

Returns an array ref with one summary hash ref per table processed, each
having the keys C<table>, C<scanned>, C<rules>, C<matched>, C<dry_run>,
and C<escalations> (an array ref of per-match details).

    my $summaries = $lilith->auto_escalate(
                                            go_back_minutes => 5,
                                            tables          => [ 'suricata', 'cape' ],
                                           );
    if ( !defined($summaries) ) {
        print "another run is still going\n";
    }

=cut

sub auto_escalate {
	my ( $self, %opts ) = @_;

	# baphomet is scanned alongside the others so a rule scoped to it can fire;
	# it is not in the rule-tables default, so an existing rule that named no
	# tables (defaulting to suricata/sagan/cape) never escalates baphomet.
	my @tables
		= ref( $opts{tables} ) eq 'ARRAY' && @{ $opts{tables} }
		? @{ $opts{tables} }
		: map { $_->{key} } @Lilith::alert_tables;
	foreach my $table (@tables) {
		$self->_validate_table($table);
	}

	my $minutes = defined( $opts{go_back_minutes} ) ? $opts{go_back_minutes} : 5;
	if ( $minutes !~ /^[0-9]+$/ ) {
		die( '"' . $minutes . '" for go_back_minutes is not numeric' );
	}

	my $dry = $opts{dry_run}                                              ? 1                   : 0;
	my $by  = defined( $opts{requested_by} ) && $opts{requested_by} ne '' ? $opts{requested_by} : 'auto';

	my $dbh = $self->_escalation_dbh;

	# name -> id map so escalate_to can use target names
	my %target_id = map { $_->{name} => $_->{id} }
		@{ $dbh->selectall_arrayref( 'select id, name from escalation_targets;', { Slice => {} } ) };

	if ( !$dry && !$self->job_lock('auto_escalate') ) {
		return undef;
	}

	my @summaries;
	eval {
		foreach my $table (@tables) {
			push(
				@summaries,
				$self->_auto_escalate_table(
					dbh          => $dbh,
					table        => $table,
					minutes      => $minutes,
					dry_run      => $dry,
					requested_by => $by,
					target_id    => \%target_id,
				)
			);
		} ## end foreach my $table (@tables)
	};
	my $error = $@;

	if ( !$dry ) {
		$self->job_unlock('auto_escalate');
	}
	if ( $error ne '' ) {
		die($error);
	}

	return \@summaries;
} ## end sub auto_escalate

# Processes a single table for auto_escalate: load the enabled rules scoped to
# it, gather the alerts in the window that have not been considered yet, run the
# two through Lilith::AutoEscalate, and escalate each match to the targets its
# rule names. Split out of auto_escalate so that method is just the loop over
# tables. See auto_escalate for what the options mean to a caller.
#
# Every scanned alert is stamped considered (unless this is a dry run), so the
# next run does not weigh it again. Those no rule matched are stamped together
# before anything is sent. Each of the rest is stamped once every rule that
# matched it has been dealt with, so a run that dies does not leave ones already
# sent to be sent again.
#
# Args:
#
#   - dbh :: the DBI handle to work on, so every table in one auto_escalate run
#     shares a connection.
#   - table :: the short table type being scanned -- 'suricata', 'sagan',
#     'cape', or 'baphomet'.
#   - minutes :: how far back to gather alerts, in minutes. Only bounds the
#     scan; the per-alert auto_escalated stamp is what prevents a second look.
#   - dry_run :: when true, work out what would be escalated, send nothing, and
#     leave the alerts unstamped so a real run still sees them.
#   - requested_by :: who to record as having asked, e.g. 'auto'. The matching
#     rule's name is appended, giving 'auto:high malscore' in the audit trail.
#   - target_id :: hash ref of target name to target ID, so a rule may name its
#     targets rather than number them. Built once by auto_escalate.
#
# Returns: a summary hash ref for this table:
#
#     {
#       table   => 'suricata',
#       scanned => 41,           # alerts considered this run
#       rules   => 3,            # enabled rules scoped to this table
#       matched => 2,            # rule/alert pairs that matched
#       dry_run => 0,
#       escalations => [         # one entry per match, empty when none
#         {
#           rule_id   => 7,
#           rule_name => 'high malscore',
#           alert_id  => 1234,
#           target_ids      => [ 3 ],    # resolved, deduped
#           unknown_targets => [],       # names that resolved to nothing
#           status    => 'escalated',    # or dry-run, no-targets, error
#           results   => [ ... ],        # as escalate returns, for those sent
#           error     => '...',          # only when status is error
#         },
#       ],
#     }
#
#     my $summary = $self->_auto_escalate_table(
#         dbh          => $dbh,
#         table        => 'suricata',
#         minutes      => 60,
#         dry_run      => 0,
#         requested_by => 'auto',
#         target_id    => { 'soc-hook' => 3 },
#     );
sub _auto_escalate_table {
	my ( $self, %opts ) = @_;

	my $dbh         = $opts{dbh};
	my $table       = $opts{table};
	my $alert_table = $Lilith::alert_table_for{$table}{table};
	my $time_column = $Lilith::alert_table_for{$table}{time_column};

	# enabled rules scoped to this table
	my $rules
		= $dbh->selectall_arrayref(
			'select * from auto_escalations where enabled = true and ? = ANY(tables) order by priority asc, id asc;',
			{ Slice => {} }, $table );
	$_->{rule} = $self->_decode_jsonb_hash( $_->{rule} ) foreach @{$rules};

	# candidate alerts: not yet considered, within the window
	my $events = $dbh->selectall_arrayref(
		'select * from '
			. $alert_table
			. ' where auto_escalated is null and '
			. $time_column
			. ' >= CURRENT_TIMESTAMP - interval \''
			. ( $opts{minutes} + 0 )
			. ' minutes\' order by id asc;',
		{ Slice => {} }
	);

	my $summary = {
		table       => $table,
		scanned     => scalar( @{$events} ),
		rules       => scalar( @{$rules} ),
		matched     => 0,
		dry_run     => $opts{dry_run},
		escalations => [],
	};

	my $matches = Lilith::AutoEscalate->evaluate( rules => $rules, events => $events );

	# how many of the matches of each alert are yet to be dealt with, by alert ID
	my %matches_left;
	foreach my $match ( @{$matches} ) {
		$matches_left{ $match->{event}{id} }++;
	}

	if ( !$opts{dry_run} ) {
		$self->_auto_mark( [ grep { !$matches_left{ $_->{id} } } @{$events} ], $dbh, $alert_table );
	}

	foreach my $match ( @{$matches} ) {
		my $rule  = $match->{rule};
		my $event = $match->{event};
		$summary->{matched}++;

		# what to send for each action, dropping unknown target names and any
		# target an earlier action has
		my @sends;
		my @unknown;
		my %seen;
		foreach my $action ( @{ $rule->{rule}{actions} } ) {
			my @action_ids;
			foreach my $token ( @{ $action->{escalate_to} } ) {
				my $id = $token =~ /^[0-9]+$/ ? $token : $opts{target_id}{$token};
				if ( !defined($id) ) {
					push( @unknown, $token );
				} elsif ( !$seen{$id}++ ) {
					push( @action_ids, $id );
				}
			}
			next if !@action_ids;

			my $note = $action->{note};
			if ( !defined($note) || $note eq '' ) {
				$note = 'auto escalation rule "' . $rule->{name} . '"';
			}
			push( @sends, { target_ids => \@action_ids, note => $note } );
		} ## end foreach my $action ( @{ $rule->{rule}{actions} ...})
		my @ids = map { @{ $_->{target_ids} } } @sends;

		my $entry = {
			rule_id         => $rule->{id},
			rule_name       => $rule->{name},
			alert_id        => $event->{id},
			target_ids      => \@ids,
			unknown_targets => \@unknown,
		};

		if ( !@ids ) {
			$entry->{status} = 'no-targets';
		} elsif ( $opts{dry_run} ) {
			$entry->{status} = 'dry-run';
		} else {
			$entry->{results} = [];
			eval {
				foreach my $send (@sends) {
					my $results = $self->escalate(
						table        => $table,
						id           => $event->{id},
						target_ids   => $send->{target_ids},
						note         => $send->{note},
						requested_by => $opts{requested_by} . ':' . $rule->{name},
					);
					push( @{ $entry->{results} }, @{$results} );
				} ## end foreach my $send (@sends)
			};
			if ($@) {
				$entry->{status} = 'error';
				$entry->{error}  = $@;
			} else {
				$entry->{status} = 'escalated';

				my $usth
					= $dbh->prepare(
						'update auto_escalations set last_matched = now(), match_count = match_count + 1 where id = ?;'
					);
				$usth->execute( $rule->{id} );
			}
		} ## end else [ if ( !@ids ) ]

		push( @{ $summary->{escalations} }, $entry );

		$matches_left{ $event->{id} }--;
		if ( !$opts{dry_run} && $matches_left{ $event->{id} } == 0 ) {
			$self->_auto_mark( [$event], $dbh, $alert_table );
		}
	} ## end foreach my $match ( @{$matches} )

	return $summary;
} ## end sub _auto_escalate_table

# Stamps the passed alerts with auto_escalated = now() so they are not
# reconsidered on the next run. One update over an id array rather than a
# statement per alert, since a busy window can hold thousands.
#
# Args:
#
#   - $events :: array ref of the alert rows that are done with, each a hash ref
#     with at least an 'id'.
#   - $dbh :: the DBI handle to run the update on.
#   - $alert_table :: the real table name to update, e.g. 'suricata_alerts'.
#     Built by the caller from the short type, never from user input.
#
# Returns: 1 once the update has run, or undef when $events was empty and there
# was nothing to stamp.
#
#     $self->_auto_mark( \@events, $dbh, 'suricata_alerts' );
sub _auto_mark {
	my ( $self, $events, $dbh, $alert_table ) = @_;

	return if !@{$events};

	my @ids = map { $_->{id} } @{$events};

	my $sth = $dbh->prepare( 'update ' . $alert_table . ' set auto_escalated = now() where id = ANY(?::bigint[]);' );
	$sth->execute( \@ids );

	return 1;
} ## end sub _auto_mark

# validates a tables list against the known table types, returning a de-duped
# array ref. baphomet is a valid table a rule may name, but it is deliberately
# left out of the default (suricata/sagan/cape) returned when none are given, so
# escalating baphomet stays opt-in: a rule must name it explicitly.
#
# Args:
#
#   - $tables :: array ref of short table type names a rule is scoped to, or
#     undef/[] for none given.
#
# Returns: an array ref of checked table types with duplicates removed and the
# caller's order kept. An empty or missing list returns the default
# [ 'suricata', 'sagan', 'cape' ]. Dies with '"$table" is not a known table
# type; valid: suricata, sagan, cape, baphomet' on the first bad entry.
#
#     $self->_auto_check_tables( [ 'cape', 'cape' ] );    # [ 'cape' ]
#     $self->_auto_check_tables(undef);    # [ 'suricata', 'sagan', 'cape' ]
sub _auto_check_tables {
	my ( $self, $tables ) = @_;

	if ( ref($tables) ne 'ARRAY' || !@{$tables} ) {
		return [ 'suricata', 'sagan', 'cape' ];
	}

	my %seen;
	my @out;
	foreach my $table ( @{$tables} ) {
		$self->_validate_table($table);
		push( @out, $table ) if !$seen{$table}++;
	}

	return \@out;
} ## end sub _auto_check_tables

1;
