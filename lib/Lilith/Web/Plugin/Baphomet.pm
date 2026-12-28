package Lilith::Web::Plugin::Baphomet;

use Mojo::Base 'Mojolicious::Plugin';

=head1 NAME

Lilith::Web::Plugin::Baphomet - the part of L<Lilith::Web> for reading the subjects of a Baphomet record.

=head1 DESCRIPTION

Adds the helpers below, each described where it is added. Loaded by L<Lilith::Web>,
which passes it the parsed config as a hash ref.

=cut

sub register {
	my ( $self, $app, $toml ) = @_;

	# The Subjects view of a Baphomet record: every subject var it carries, with
	# the value it was seen as and the score it stands at. Baphomet reports those
	# in three separate keys -- subject_vars is everything captured,
	# subject_vars_scores what each is holding, subjects_crossed only the vars
	# that reached a threshold -- and none on its own says what a reader wants to
	# know, so they are stitched back together here for the search results column
	# and the event page field alike.
	#
	# Args:
	#
	#   - $raw :: the record's decoded raw EVE record as a hash ref. Tolerant of
	#     undef or a non-hash, neither of which has anything to combine.
	#
	# Returns: a hash ref keyed by var name, each value a hash ref of:
	#
	#   - val :: the captured value, as subject_vars held it -- a plain string, or
	#     a { hostname => ..., ip => [ ... ] } hash ref where a usedns rule
	#     resolved it. Absent for a var that somehow only shows up scored.
	#   - score :: the var's score, always present. From subject_vars_scores,
	#     falling back to the crossing score, and 0 for a var holding neither --
	#     which is what a var with nothing held actually stands at. A var whose
	#     value resolved to several addresses scores each of them separately
	#     against the one threshold, so the highest of them is the var's score.
	#   - crossed :: 1 for a var that reached its threshold, absent otherwise. The
	#     score alone no longer says so, and on a multi var record which var
	#     tripped the rule is the whole point.
	#
	# The hash is empty for a record with no subject vars at all, which is the
	# caller's cue to render nothing rather than an empty object.
	#
	#     $c->baphomet_subjects( { subject_vars        => { SRC => '1.2.3.4', USER => 'root' },
	#                              subject_vars_scores => { SRC => 9.5, USER => 3 },
	#                              subjects_crossed    => { SRC => 9.5 } } );
	#     # { SRC  => { val => '1.2.3.4', score => 9.5, crossed => 1 },
	#     #   USER => { val => 'root',    score => 3 } }
	$app->helper(
		baphomet_subjects => sub {
			my ( $c, $raw ) = @_;

			return {} unless ref($raw) eq 'HASH';

			my $vars    = ref( $raw->{subject_vars} ) eq 'HASH'        ? $raw->{subject_vars}        : {};
			my $scores  = ref( $raw->{subject_vars_scores} ) eq 'HASH' ? $raw->{subject_vars_scores} : {};
			my $crossed = ref( $raw->{subjects_crossed} ) eq 'HASH'    ? $raw->{subjects_crossed}    : {};

			my %subjects;
			foreach my $var ( keys %{$vars}, keys %{$scores}, keys %{$crossed} ) {
				next if $subjects{$var};

				# a resolved var holds a value => score hash rather than the one
				# number, its addresses having raced the same threshold
				my $score = exists $scores->{$var} ? $scores->{$var} : $crossed->{$var};
				if ( ref($score) eq 'HASH' ) {
					($score) = sort { $b <=> $a } grep { defined($_) && !ref($_) } values %{$score};
				}

				$subjects{$var} = {
					( exists $vars->{$var}    ? ( val     => $vars->{$var} ) : () ),
					( exists $crossed->{$var} ? ( crossed => 1 )             : () ),
					score => ( defined($score) && !ref($score) ) ? $score : 0,
				};
			} ## end foreach my $var ( keys %{$vars}, keys %{$scores...})

			return \%subjects;
		}
	);

	# The one line render of the above, for the search results Subjects column:
	# var=value (score) per subject, sorted by var name. A nested table in that
	# cell reads as a box drawn around nothing and makes the row as tall as its
	# subject count, so the column stays one line and the event page card is where
	# the same map gets a table.
	#
	# Args:
	#
	#   - $raw :: the record's decoded raw EVE record as a hash ref, as
	#     baphomet_subjects takes it.
	#
	# Returns: the rendered line, or '' for a record with no subject vars -- which
	# the column renders as an empty cell rather than special casing.
	#
	# A var that crossed its threshold is marked with a leading ! -- every var
	# carries a score now, so nothing else on the line says which one tripped the
	# rule.
	#
	# A var a usedns rule resolved shows its hostname, falling back to the first
	# address it resolved to, since the whole { hostname, ip } structure does not
	# belong on one line. A var that appears with no value to show renders as its
	# name and score alone.
	#
	#     $c->baphomet_subjects_line( { subject_vars        => { SRC => '1.2.3.4', USER => 'root' },
	#                                   subject_vars_scores => { SRC => 9.5, USER => 3 },
	#                                   subjects_crossed    => { SRC => 9.5 } } );
	#     # '!SRC=1.2.3.4 (9.5), USER=root (3)'
	$app->helper(
		baphomet_subjects_line => sub {
			my ( $c, $raw ) = @_;

			my $subjects = $c->baphomet_subjects($raw);

			my @rendered;
			foreach my $var ( sort keys %{$subjects} ) {
				my $value = $subjects->{$var}{val};
				if ( ref($value) eq 'HASH' ) {
					$value
						= defined( $value->{hostname} )  ? $value->{hostname}
						: ref( $value->{ip} ) eq 'ARRAY' ? $value->{ip}[0]
						:                                  undef;
				} elsif ( ref($value) eq 'ARRAY' ) {
					$value = join( ', ', @{$value} );
				}

				my $subject = $subjects->{$var}{crossed} ? '!' . $var : $var;
				$subject .= '=' . $value if ( defined($value) && !ref($value) );
				push( @rendered, $subject . ' (' . $subjects->{$var}{score} . ')' );
			} ## end foreach my $var ( sort keys %{$subjects} )

			return join( ', ', @rendered );
		}
	);
} ## end sub register

1;
