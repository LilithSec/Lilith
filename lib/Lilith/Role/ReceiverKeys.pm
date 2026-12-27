package Lilith::Role::ReceiverKeys;

use 5.006;
use strict;
use warnings;
use Digest::SHA qw(sha256_base64);

# last, so that nothing imported above is taken for a method
use Role::Tiny;

=head1 NAME

Lilith::Role::ReceiverKeys - the part of L<Lilith> for the API keys of the receiver.

=head1 DESCRIPTION

These are methods of L<Lilith>, kept here to keep them together. This is not for
use by itself.

=head1 METHODS

=head2 receiver_apikey_auth

Look up a receiver API key by its bearer token and verify the client IP is
permitted. Returns the key row (hash ref) on success, or undef when the key is
unknown, disabled, or the IP is not contained by one of the key's
C<allowed_ips>. The instance restriction is checked separately with
L</receiver_apikey_instance_ok> once the pushed row's instance is known.

    my $key = $lilith->receiver_apikey_auth( apikey => $token, ip => $client_ip );

The IP containment runs in the database (C<< inet <<= any(cidr[]) >>) so subnet
entries and IPv6 are handled correctly. A key with no C<allowed_ips> is not
restricted by IP. On a successful lookup the key's C<last_used> is stamped on a
best-effort basis.

=cut

sub receiver_apikey_auth {
	my ( $self, %opts ) = @_;

	return undef unless defined $opts{apikey} && $opts{apikey} ne '';

	# Only bind a syntactically plausible IP; anything else binds as NULL so a
	# key with an IP restriction fails closed instead of erroring on the cast.
	my $ip = ( defined $opts{ip} && $opts{ip} =~ /\A[0-9a-fA-F:.]+\z/ ) ? $opts{ip} : undef;

	my $dbh = $self->_escalation_dbh;
	my $sth
		= $dbh->prepare( 'select * from receiver_apikeys'
			. ' where key_sha256 = ? and enabled'
			. '   and ( allowed_ips is null or array_length(allowed_ips, 1) is null'
			. '         or ?::inet <<= any(allowed_ips) );' );
	$sth->execute( sha256_base64( $opts{apikey} ), $ip );
	my $row = $sth->fetchrow_hashref;

	return undef unless $row;

	# best-effort usage stamp; never fail auth over it
	eval { $dbh->do( 'update receiver_apikeys set last_used = now() where id = ?;', undef, $row->{id} ); };

	return $row;
} ## end sub receiver_apikey_auth

=head2 receiver_apikey_instance_ok

Whether a key row (as returned by L</receiver_apikey_auth>) permits writing the
given instance. A key with no C<allowed_instances> permits any instance;
otherwise the instance must match one of the patterns, where C<*> and C<?> are
shell-style wildcards (C<foo-*> matches every instance beginning C<foo->). A
pattern with no wildcards is an exact match.

    if ( $lilith->receiver_apikey_instance_ok( $key, $instance ) ) { ... }

=cut

sub receiver_apikey_instance_ok {
	my ( $self, $key, $instance ) = @_;

	my $allowed = ref $key eq 'HASH' ? $key->{allowed_instances} : undef;
	return 1 if ref $allowed ne 'ARRAY' || !@{$allowed};

	return 0 unless defined $instance;

	foreach my $pattern ( @{$allowed} ) {
		next unless defined $pattern;
		return 1 if $instance =~ $self->_instance_regex($pattern);
	}

	return 0;
} ## end sub receiver_apikey_instance_ok

# Compile a shell-style instance pattern ('*' and '?' wildcards) into an
# anchored regex. Everything else matches literally, so a pattern with no
# wildcards is an exact match -- the same behavior a plain instance name had
# before wildcards were supported. Anchoring is what keeps 'foo' from matching
# 'barfoo'.
#
# Args:
#
#   - $pattern :: the instance pattern off a receiver key's allowed_instances,
#     e.g. 'foo-pie' for an exact match or 'foo-*' for every instance whose
#     name begins 'foo-'. '?' stands for exactly one character.
#
# Returns: a compiled Regexp anchored at both ends, ready to match an
# instance name against.
#
#     my $re = $self->_instance_regex('foo-*');
#     'foo-pie' =~ $re;    # true
#     'barfoo'  =~ $re;    # false
sub _instance_regex {
	my ( $self, $pattern ) = @_;

	my $re = quotemeta $pattern;
	$re =~ s/\\\*/.*/g;
	$re =~ s/\\\?/./g;

	return qr/\A$re\z/;
}

=head2 receiver_apikey_create

Create a receiver API key. Generates the bearer token, stores only its SHA-256,
and returns C<< { id => $id, apikey => $token } >>. The plaintext token is
returned only here and is not recoverable afterwards.

    my $new = $lilith->receiver_apikey_create(
        name              => 'sensor1',
        allowed_ips       => [ '10.0.0.0/8', '192.168.1.5/32' ],  # optional
        allowed_instances => [ 'foo-*' ],                         # optional
        description       => '...',                               # optional
        enabled           => 1,                                   # default 1
    );

C<allowed_ips> / C<allowed_instances> are array refs; omit or pass an empty ref
to leave that axis unrestricted. Invalid CIDR values are rejected by the
database.

=cut

sub receiver_apikey_create {
	my ( $self, %opts ) = @_;

	die('"name" is required') if !defined $opts{name} || $opts{name} eq '';

	my $enabled = ( !defined $opts{enabled} || $opts{enabled} ) ? 1 : 0;

	my $token = $self->_receiver_key_generate;

	my $dbh = $self->_escalation_dbh;
	my $sth
		= $dbh->prepare( 'insert into receiver_apikeys'
			. ' ( name, key_sha256, enabled, allowed_ips, allowed_instances, description )'
			. ' VALUES ( ?, ?, ?, ?, ?, ? ) RETURNING id;' );
	$sth->execute( $opts{name}, sha256_base64($token), $enabled,
		@opts{qw( allowed_ips allowed_instances description )} );

	my ($id) = $sth->fetchrow_array;

	return { id => $id, apikey => $token };
} ## end sub receiver_apikey_create

=head2 receiver_apikey_get

Fetch one receiver API key row by numeric id. Dies if the id is missing,
non-numeric, or unknown. The row carries only C<key_sha256>, never the token.

    my $key = $lilith->receiver_apikey_get($id);

=cut

sub receiver_apikey_get {
	my ( $self, $id ) = @_;

	die('receiver api key id is required and must be numeric')
		if !defined $id || $id !~ /^[0-9]+$/;

	my $dbh = $self->_escalation_dbh;
	my $sth = $dbh->prepare('select * from receiver_apikeys where id = ?;');
	$sth->execute($id);

	my $row = $sth->fetchrow_hashref;
	die( 'no receiver api key with the id "' . $id . '"' ) if !$row;

	return $row;
} ## end sub receiver_apikey_get

=head2 receiver_apikeys

Return an array ref of every receiver API key row, ordered by name. Rows carry
only C<key_sha256>, never the token.

    my $keys = $lilith->receiver_apikeys;

=cut

sub receiver_apikeys {
	my ($self) = @_;

	my $dbh = $self->_escalation_dbh;

	return $dbh->selectall_arrayref( 'select * from receiver_apikeys order by name;', { Slice => {} } );
}

=head2 receiver_apikey_update

Update a receiver API key's metadata and restrictions. The token itself is never
changed; rotate a key by deleting and recreating it.

    $lilith->receiver_apikey_update(
        id                => $id,
        enabled           => 0,
        allowed_ips       => [ '10.0.0.0/8' ],  # replaces; [] clears (any)
        allowed_instances => [ 'foo-*' ],       # replaces; [] clears (any)
    );

Only the keys present in C<%opts> are changed; C<allowed_ips> /
C<allowed_instances> are replaced when supplied (an empty array ref clears the
restriction).

=cut

sub receiver_apikey_update {
	my ( $self, %opts ) = @_;

	my $existing = $self->receiver_apikey_get( $opts{id} );

	my $name        = defined( $opts{name} ) && $opts{name} ne '' ? $opts{name} : $existing->{name};
	my $enabled     = exists $opts{enabled}     ? ( $opts{enabled} ? 1 : 0 )    : ( $existing->{enabled} ? 1 : 0 );
	my $description = exists $opts{description} ? $opts{description}            : $existing->{description};

	my $ips       = exists $opts{allowed_ips}       ? $opts{allowed_ips}       : $existing->{allowed_ips};
	my $instances = exists $opts{allowed_instances} ? $opts{allowed_instances} : $existing->{allowed_instances};

	my $dbh = $self->_escalation_dbh;
	my $sth = $dbh->prepare( 'update receiver_apikeys set name = ?, enabled = ?, allowed_ips = ?,'
			. ' allowed_instances = ?, description = ?, updated = now() where id = ?;' );
	$sth->execute( $name, $enabled, $ips, $instances, $description, $opts{id} );

	return 1;
} ## end sub receiver_apikey_update

=head2 receiver_apikey_delete

Delete a receiver API key by numeric id.

    $lilith->receiver_apikey_delete($id);

=cut

sub receiver_apikey_delete {
	my ( $self, $id ) = @_;

	die('receiver api key id is required and must be numeric')
		if !defined $id || $id !~ /^[0-9]+$/;

	my $dbh = $self->_escalation_dbh;
	$dbh->prepare('delete from receiver_apikeys where id = ?;')->execute($id);

	return 1;
} ## end sub receiver_apikey_delete

# Generate a fresh bearer token: 32 random bytes as 64 hex characters.
#
# Crypt::URandom is loaded at call time rather than up top because minting a
# key is a rare administrative act, while this module is loaded by every daemon
# and CLI run.
#
# Args: none.
#
# Returns: the token as a 64 character lowercase hex string. Only the caller
# ever sees it in the clear -- receiver_apikey_create stores the SHA-256 and
# hands the plaintext back once.
#
#     my $token = $self->_receiver_key_generate;
#     # '3f9c...' , 64 hex characters
sub _receiver_key_generate {
	my ($self) = @_;

	require Crypt::URandom;
	return unpack( 'H*', Crypt::URandom::urandom(32) );
}

1;
