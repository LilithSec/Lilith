package Lilith::Web::Plugin::Virani;

use Mojo::Base 'Mojolicious::Plugin';
use File::Temp ();

=head1 NAME

Lilith::Web::Plugin::Virani - the part of L<Lilith::Web> for fetching PCAPs from Virani.

=head1 DESCRIPTION

Adds the helpers below, each described where it is added. Loaded by L<Lilith::Web>,
which passes it the parsed config as a hash ref.

=cut

sub register {
	my ( $self, $app, $toml ) = @_;

	# Remote Virani instances for PCAP retrieval. Each is a [virani.NAME] table
	# with at least a 'url' pointing at a mojo-virani server. The PCAP download
	# feature in the event view is enabled whenever one or more are configured.
	my %virani;
	if ( ref $toml->{virani} eq 'HASH' ) {
		foreach my $name ( keys %{ $toml->{virani} } ) {
			my $cfg = $toml->{virani}{$name};
			next unless ref $cfg eq 'HASH' && defined $cfg->{url} && $cfg->{url} ne '';
			$virani{$name} = $cfg;
		}
	}
	$app->helper( virani_remotes => sub { \%virani } );
	$app->helper( virani_enabled => sub { scalar( keys %virani ) ? 1 : 0 } );

	# Whether the standalone Virani PCAP search (arbitrary filter/time range) may
	# download through the web server. When off, that tool only builds the local
	# virani command. Off by default because it exposes arbitrary captures.
	$app->helper( virani_search_enable => sub { $toml->{virani_search_enable} ? 1 : 0 } );

	# A ready Virani::Client for the named remote, or undef if unknown/unusable.
	$app->helper(
		virani_client_for => sub {
			my ( $c, $name ) = @_;
			my $cfg = ( defined $name && $virani{$name} ) ? $virani{$name} : undef;
			return undef unless $cfg;
			my $client = eval {
				require Virani::Client;
				Virani::Client->new(
					url             => $cfg->{url},
					apikey          => $cfg->{apikey},
					timeout         => ( defined $cfg->{timeout} ? $cfg->{timeout} + 0 : 60 ),
					verify_hostname =>
						( defined $cfg->{verify_hostname} ? ( $cfg->{verify_hostname} ? 1 : 0 ) : 1 ),
				);
			};
			if ($@) {
				warn( 'Lilith: failed to create Virani::Client for "' . $name . '": ' . $@ );
			}
			return $client;
		}
	);

	# Run $fetch_code->($tmpfile) (which fetches a PCAP into that path via some
	# Virani::Client method) and stream the result back as a download named
	# $download_name. The blocking fetch runs in a subprocess so the event loop
	# stays responsive. Shared by the per-event download, the standalone search,
	# and cached-PCAP retrieval.
	$app->helper(
		virani_stream_pcap => sub {
			my ( $c, $fetch_code, $download_name ) = @_;

			my $tmp = File::Temp->new( SUFFIX => '.pcap' );
			return $c->in_subprocess(
				sub {
					# Virani::Client fetch methods print to STDOUT; discard it.
					local *STDOUT;
					open( STDOUT, '>', \my $ignore ) or 1;
					$fetch_code->( $tmp->filename );

					open( my $fh, '<:raw', $tmp->filename ) or return undef;
					local $/;
					return scalar <$fh>;
				},
				sub {
					my ($bytes) = @_;
					if ( !defined $bytes ) {
						return $c->render( text => 'failed to read fetched PCAP', status => 500 );
					}
					$c->res->headers->content_type('application/vnd.tcpdump.pcap');
					$c->res->headers->content_disposition( 'attachment; filename="' . $download_name . '"' );
					return $c->render( data => $bytes );
				},
				sub { return $c->render( text => 'PCAP fetch failed: ' . $_[0], status => 502 ); },
			);
		}
	);
} ## end sub register

1;
