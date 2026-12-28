package Lilith::Web::Plugin::Cape;

use Mojo::Base 'Mojolicious::Plugin';

=head1 NAME

Lilith::Web::Plugin::Cape - the part of L<Lilith::Web> for submitting to CAPE and fetching results from it.

=head1 DESCRIPTION

Adds the helpers below, each described where it is added. Loaded by L<Lilith::Web>,
which passes it the parsed config as a hash ref.

=cut

sub register {
	my ( $self, $app, $toml ) = @_;

	# CAPE submission. cape_enable turns the feature on; the [cape_servers.NAME]
	# tables are the CAPE boxes samples may be submitted to and cape_slug is the
	# default slug. Off by default, since a submission pushes a file to an outside
	# service; the feature is available only when enabled and at least one server
	# with a url is configured (mirrors the virani gate).
	my %cape_servers;
	if ( ref $toml->{cape_servers} eq 'HASH' ) {
		foreach my $name ( keys %{ $toml->{cape_servers} } ) {
			my $cfg = $toml->{cape_servers}{$name};
			next unless ref $cfg eq 'HASH' && defined $cfg->{url} && $cfg->{url} ne '';
			$cape_servers{$name} = $cfg;
		}
	}
	my $cape_slug = ( defined $toml->{cape_slug} && $toml->{cape_slug} ne '' ) ? $toml->{cape_slug} : 'lilith';

	# normalized to 1/0 so the helpers hand out a plain number rather than the
	# parser's boolean object
	my $cape_enabled = $toml->{cape_enable} ? 1 : 0;
	$app->helper( cape_servers        => sub { \%cape_servers } );
	$app->helper( cape_slug           => sub { $cape_slug } );
	$app->helper( cape_submit_enabled => sub { ( $cape_enabled && scalar keys %cape_servers ) ? 1 : 0 } );

	# CAPE detonation results. The same nergal box a sample is submitted to also
	# serves that task's detonation results (screenshots, lite.json, the report
	# html) under /results/<task_id>, gated on the nergal side by its own
	# results_auth/results_apikey. A cape event carries the instance it detonated
	# on and its task id, so results are fetched from the [cape_servers.NAME]
	# whose NAME matches the event's instance. results_url defaults to the
	# submission url and results_apikey to apikey, so a single-endpoint box needs
	# no extra config. Built independently of cape_enable: fetching results is
	# read-only (it never pushes a sample out), so it stays available even when
	# submission is turned off.
	#
	# An optional web_url points at that box's CAPEv2 web UI (distinct from the
	# nergal endpoint); when set, the event page links out to the full styled
	# report at <web_url>/analysis/<task_id>/. Without it, the page instead offers
	# the report html streamed back through nergal, which renders unstyled since
	# nergal serves only the fixed result files, not the report's static assets.
	my %cape_results;
	if ( ref $toml->{cape_servers} eq 'HASH' ) {
		foreach my $name ( keys %{ $toml->{cape_servers} } ) {
			my $cfg = $toml->{cape_servers}{$name};
			next unless ref $cfg eq 'HASH';
			my $results_url
				= ( defined $cfg->{results_url} && $cfg->{results_url} ne '' ) ? $cfg->{results_url} : $cfg->{url};
			next unless defined $results_url && $results_url ne '';
			$results_url =~ s{/+\z}{};                    # normalise; /results/<task_id> is appended to this
			my $results_apikey = defined $cfg->{results_apikey} ? $cfg->{results_apikey} : $cfg->{apikey};
			my $web_url        = ( defined $cfg->{web_url} && $cfg->{web_url} ne '' ) ? $cfg->{web_url} : undef;
			$web_url =~ s{/+\z}{} if defined $web_url;    # /analysis/<task_id>/ is appended to this
			$cape_results{$name} = {
				url => $results_url,
				apikey => ( defined $results_apikey ? $results_apikey : '' ),
				verify_hostname => ( $cfg->{verify_hostname} ? 1 : 0 ),
				( defined $web_url ? ( web_url => $web_url ) : () ),
			};
		} ## end foreach my $name ( keys %{ $toml->{cape_servers...}})
	} ## end if ( ref $toml->{cape_servers} eq 'HASH' )
	$app->helper( cape_results         => sub { \%cape_results } );
	$app->helper( cape_results_enabled => sub { scalar keys %cape_results ? 1 : 0 } );
	$app->helper(
		cape_results_for => sub {
			my ( $c, $instance ) = @_;
			return ( defined $instance ) ? $cape_results{$instance} : undef;
		}
	);

	# A sample can exceed Mojolicious's default 16 MiB request cap, which would
	# drop the upload connection (a fetch NetworkError in the browser). Raise it
	# when submission is on; cape_max_upload_size (bytes) overrides the 1 GiB
	# default, matching the mojo_cape_submit receiver's generous limit.
	if ( $cape_enabled && keys %cape_servers ) {
		my $max_upload
			= ( defined $toml->{cape_max_upload_size} && $toml->{cape_max_upload_size} =~ /^[0-9]+$/ )
			? $toml->{cape_max_upload_size} + 0
			: 1073741824;
		$app->max_request_size($max_upload);
	}

	# A ready Lilith::CapeSubmit built from the config, or undef when the feature
	# is off. Cached; it holds only config data so it forks cleanly into the
	# submission subprocess.
	my $cape_submitter;
	$app->helper(
		cape_submitter => sub {
			return undef unless $_[0]->cape_submit_enabled;
			return $cape_submitter if $cape_submitter;
			require Lilith::CapeSubmit;
			$cape_submitter = Lilith::CapeSubmit->new(
				enabled => 1,
				slug    => $cape_slug,
				servers => \%cape_servers,
			);
			return $cape_submitter;
		}
	);
} ## end sub register

1;
