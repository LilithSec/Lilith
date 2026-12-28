package Lilith::Web::Plugin::Escalation;

use Mojo::Base 'Mojolicious::Plugin';

=head1 NAME

Lilith::Web::Plugin::Escalation - the part of L<Lilith::Web> for the escalation settings and permission checks.

=head1 DESCRIPTION

Adds the helpers below, each described where it is added. Loaded by L<Lilith::Web>,
which passes it the parsed config as a hash ref.

=cut

sub register {
	my ( $self, $app, $toml ) = @_;

	# Whether the escalation system is available in the web UI. Off by
	# default as the escalation endpoints can push data at outside services
	# and change escalation target config.
	$app->helper( escalation_enable => sub { $toml->{escalation_enable} ? 1 : 0 } );

	# Whether escalation targets may be created/edited/deleted/tested from the
	# web UI. Off by default and separate from escalation_enable: viewing the
	# configured targets is read only, while editing them changes where alerts
	# are sent and can push test data at outside services. The /escalation view
	# and its read endpoints are gated by escalation_enable; the /escalation/edit
	# page and the mutating target endpoints additionally require this.
	$app->helper( escalation_manage_enable => sub { $toml->{escalation_manage_enable} ? 1 : 0 } );

	# Whether auto escalation rules may be created/edited/deleted from the web
	# UI. Off by default and separate from escalation_enable: a saved+enabled
	# rule escalates automatically on the timer with no human in the loop, so
	# editing it is more sensitive than the manual escalate button. The
	# /auto_escalation page and its read/preview endpoints are gated by
	# escalation_enable; only the mutating endpoints additionally require this.
	$app->helper( auto_escalation_manage_enable => sub { $toml->{auto_escalation_manage_enable} ? 1 : 0 } );

	# Read tier gate shared by the escalation and auto escalation controllers;
	# returns 1 when the caller may proceed, else renders the 404 and returns 0.
	$app->helper(
		require_escalation_view => sub {
			my $controller = shift;

			if ( !$controller->escalation_enable ) {
				$controller->reply->not_found;
				return 0;
			}

			return 1;
		}
	);

	# Write tier gate shared by the escalation and auto escalation controllers;
	# view must be allowed and the passed management flag explicitly enabled.
	# Renders a 404 (view off) or a 403 with the passed message (management off)
	# and returns 0 on refusal.
	$app->helper(
		require_escalation_manage => sub {
			my ( $controller, $manage_enabled, $disabled_message ) = @_;

			return 0 unless $controller->require_escalation_view;

			if ( !$manage_enabled ) {
				$controller->render( json => { error => $disabled_message }, status => 403 );
				return 0;
			}

			return 1;
		}
	);
} ## end sub register

1;
