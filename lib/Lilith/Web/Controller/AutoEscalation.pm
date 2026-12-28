package Lilith::Web::Controller::AutoEscalation;

use Mojo::Base 'Mojolicious::Controller';
use Mojo::JSON qw(to_json);

=head1 NAME

Lilith::Web::Controller::AutoEscalation - Auto escalation rule controller for Lilith::Web.

=head1 DESCRIPTION

Management page and JSON API for auto escalation rules. Rules live in
the auto_escalations SQL table; each holds a match/actions DSL (see
L<Lilith::AutoEscalate>) that auto_escalate() evaluates against alerts
on a timer, escalating matches to the named escalation targets.

Gating is two tiered, both off by default:

    - escalation_enable gates the page and the read/preview endpoints
      (index, rules, preview). When off every action 404s, exactly like
      the rest of the escalation UI.

    - auto_escalation_manage_enable additionally gates the mutating
      endpoints (save, delete, toggle). When it is off those return 403
      and the page renders read only: a saved+enabled rule escalates
      automatically with no human in the loop, so editing rules from the
      web UI is opt in separately from viewing them.

Preview never sends and never marks any alert as considered, so it is
safe in the read tier.

=cut

# write tier gate: the require_escalation_manage helper in
# Lilith::Web::Plugin::Escalation (which documents the two refusal tiers), bound
# to this controller's management flag and refusal message. Renders the refusal
# and returns 0, so a caller reads as
#
#     return unless $self->_require_manage;
sub _require_manage {
	my $self = shift;

	return $self->require_escalation_manage( $self->auto_escalation_manage_enable,
		'auto escalation management is disabled' );
}

# A copy of the passed structure with integers of more than 15 digits made strings, as
# JavaScript rounds those. The rules compare the two the same.
#
# Plain function, not a method.
#
# Args:
#
#   - $data :: what is to be sent as JSON, any mix of hash refs, array refs, and
#     scalars.
#
# Returns: the copy. Anything else in it, such as JSON booleans, is as it was.
#
#     _long_numbers_as_text( { value => 1234567890123456789 } );
#     # { value => '1234567890123456789' }
sub _long_numbers_as_text {
	my ($data) = @_;

	if ( ref($data) eq 'HASH' ) {
		return { map { $_ => _long_numbers_as_text( $data->{$_} ) } keys( %{$data} ) };
	}
	if ( ref($data) eq 'ARRAY' ) {
		return [ map { _long_numbers_as_text($_) } @{$data} ];
	}
	return ( defined($data) && !ref($data) && $data =~ /\A-?[0-9]{16,}\z/ ) ? "$data" : $data;
} ## end sub _long_numbers_as_text

=head2 index

Renders the auto escalation rule management page. Read only unless
auto_escalation_manage_enable is set.

=cut

sub index {
	my $self = shift;

	return unless $self->require_escalation_view;

	my $rules   = [];
	my $targets = [];
	my $error;

	eval { $rules = $self->lilith->auto_escalations; };
	$error = $@ if $@;

	# the escalate_to picker offers the configured target names
	eval { $targets = $self->lilith->escalation_targets; };
	$error = $@ if $@ && !$error;

	my $can_manage = $self->auto_escalation_manage_enable;

	$self->stash(
		rules        => $rules,
		can_manage   => $can_manage,
		error        => $error,
		rules_json   => to_json( _long_numbers_as_text($rules) ),
		targets_json => to_json(
			[ map { { id => $_->{id}, name => $_->{name}, enabled => ( $_->{enabled} ? 1 : 0 ) } } @$targets ]
		),
	);
} ## end sub index

=head2 rules

Returns every auto escalation rule as JSON.

=cut

sub rules {
	my $self = shift;

	return unless $self->require_escalation_view;

	my $rules;
	eval { $rules = $self->lilith->auto_escalations; };
	return $self->render_error( $@, 500 ) if $@;

	$self->render( json => { rules => $rules } );
} ## end sub rules

=head2 save

Creates or updates a rule from a JSON body with the keys name, rule,
tables, priority, stop_on_match, enabled, description, and optionally id
(update when present). The rule DSL is validated by check_rule, so a bad
rule comes back as a 400 with the reason.

=cut

sub save {
	my $self = shift;

	return unless $self->_require_manage;

	my $json = $self->req->json;
	if ( ref $json ne 'HASH' ) {
		return $self->render_error('a JSON object body is required');
	}

	my $tables = ref $json->{tables} eq 'ARRAY' ? $json->{tables} : undef;

	my $id;
	eval {
		if ( defined $json->{id} && $json->{id} ne '' ) {
			$id = $json->{id};
			die "invalid id\n" unless $id =~ /^[0-9]+$/;
			$self->lilith->auto_escalation_update(
				id            => $id,
				name          => $json->{name},
				rule          => $json->{rule},
				tables        => $tables,
				priority      => $json->{priority},
				stop_on_match => ( $json->{stop_on_match} ? 1 : 0 ),
				enabled       => ( $json->{enabled}       ? 1 : 0 ),
				description   => $json->{description},
			);
		} else {
			$id = $self->lilith->auto_escalation_create(
				name          => $json->{name},
				rule          => $json->{rule},
				tables        => $tables,
				priority      => $json->{priority},
				stop_on_match => ( $json->{stop_on_match} ? 1 : 0 ),
				enabled       => ( $json->{enabled}       ? 1 : 0 ),
				description   => $json->{description},
			);
		} ## end else [ if ( defined $json->{id} && $json->{id} ne...)]
	};
	return $self->render_error($@) if $@;

	$self->render( json => { ok => 1, id => $id } );
} ## end sub save

=head2 delete

Deletes a rule by ID.

=cut

sub delete {
	my $self = shift;

	return unless $self->_require_manage;

	my $id = $self->param('id');
	unless ( defined $id && $id =~ /^[0-9]+$/ ) {
		return $self->render_error('invalid id');
	}

	eval { $self->lilith->auto_escalation_delete($id); };
	return $self->render_error($@) if $@;

	$self->render( json => { ok => 1 } );
} ## end sub delete

=head2 toggle

Enables or disables a rule from a JSON body with a boolean 'enabled'.

=cut

sub toggle {
	my $self = shift;

	return unless $self->_require_manage;

	my $id = $self->param('id');
	unless ( defined $id && $id =~ /^[0-9]+$/ ) {
		return $self->render_error('invalid id');
	}

	my $json    = $self->req->json;
	my $enabled = ( ref $json eq 'HASH' && $json->{enabled} ) ? 1 : 0;

	eval { $self->lilith->auto_escalation_update( id => $id, enabled => $enabled ); };
	return $self->render_error($@) if $@;

	$self->render( json => { ok => 1, enabled => $enabled } );
} ## end sub toggle

=head2 preview

Dry runs a rule from a JSON body with the keys rule, table, and
optionally go_back_minutes, returning which recent alerts would match.
Nothing is escalated and no alert is marked as considered. The
evaluation runs in a subprocess so a pathological regex can not hang the
worker's event loop.

=cut

sub preview {
	my $self = shift;

	return unless $self->require_escalation_view;

	my $json = $self->req->json;
	if ( ref $json ne 'HASH' || ref $json->{rule} ne 'HASH' ) {
		return $self->render_error('a JSON object body with a "rule" object is required');
	}

	my $table = defined $json->{table} ? $json->{table} : 'suricata';
	unless ( $self->valid_alert_table($table) ) {
		return $self->render_error('invalid table');
	}

	my $minutes = defined $json->{go_back_minutes} ? $json->{go_back_minutes} : 60;
	unless ( $minutes =~ /^[0-9]+$/ ) {
		return $self->render_error('go_back_minutes must be numeric');
	}

	my $rule   = $json->{rule};
	my $lilith = $self->lilith;
	return $self->in_subprocess(
		sub {
			# guard against a runaway regex in a rule leaf
			local $SIG{ALRM} = sub { die "preview timed out\n" };
			alarm 20;
			my $result = $lilith->auto_escalation_preview(
				rule            => $rule,
				table           => $table,
				go_back_minutes => $minutes,
			);
			alarm 0;
			return $result;
		},
		sub { return $self->render( json => $_[0] ); },
		sub { return $self->render_error( $_[0] ); },
	);
} ## end sub preview

1;
