package Lilith::Role::Ingest;

use 5.006;
use strict;
use warnings;
use POE            qw(Wheel::ExtendedFollowTail);
use File::Slurp    qw( read_file write_file );
use JSON           qw( decode_json encode_json );
use Sys::Hostname  qw( hostname );
use Digest::SHA    qw(sha256_base64);
use Socket         qw( AF_INET AF_INET6 inet_pton );
use Lilith::Schema ();
use Log::Drek 'log_drek', { ident => 'lilith' };

# last, so that nothing imported above is taken for a method
use Role::Tiny;

# The event types Baphomet emits in its EVE (eve_type "baphomet"); a record with
# any other event_type is not ingested. baphomet_event_ignore (per instance)
# narrows this further.
my %BAPHOMET_EVENT_TYPES = map { $_ => 1 } qw( found banish noted alert sighting sighted );

=head1 NAME

Lilith::Role::Ingest - the part of L<Lilith> for reading EVE records and storing them.

=head1 DESCRIPTION

These are methods of L<Lilith>, kept here to keep them together. This is not for
use by itself.

=head1 METHODS

=head2 parse_eve

Parse a decoded EVE record into a row hash for its alert table. Returns a hash
ref keyed by column name (the same keys as C<@{ $Lilith::alert_columns{$type} }>),
or undef if the record is not an C<alert> event and so should be skipped.

    my $row = $lilith->parse_eve(
        type     => 'suricata',
        json     => $decoded,
        instance => 'foo-pie',
        host     => 'sensor1',
        raw      => $raw_line,
    );

Arguments.

    - type :: 'suricata', 'sagan', 'cape', or 'baphomet'. Required.

    - json :: The decoded EVE record, a hash ref. Required.

    - instance :: Instance name recorded on the row. For baphomet it falls back
      to the record's C<kur> when not given.

    - host :: Host the instance runs on. Stored as C<host> for Suricata and as
      C<instance_host> for Sagan and CAPE. For baphomet the C<host> column is
      the record's own C<hostname>, falling back to this argument.

    - raw :: The raw EVE line, stored verbatim in the C<raw> column.

For Suricata and Sagan an C<event_id> is derived as the SHA256 (base64) of
instance + host + timestamp + flow_id + in_iface. L<App::Lilu> uses the same
recipe, so a sensor running Lilu and Lilith itself compute the same handle for
a given event. Baphomet has no flow identity, so its C<event_id> uses a
different recipe; see the comment on C<_parse_baphomet>.

=cut

sub parse_eve {
	my ( $self, %opts ) = @_;

	my $json = $opts{json};

	# every parser needs a decoded record to work from
	if ( !defined($json) || ref($json) ne 'HASH' ) {
		return undef;
	}

	my $type     = $opts{type};
	my $instance = $opts{instance};
	my $host     = $opts{host};

	# Baphomet has its own event_type vocabulary (found/banish/noted/alert/
	# sighting/sighted) and row shape, so it is dispatched on the configured type
	# before the suricata/sagan/cape 'alert'-only guard below -- which would
	# otherwise drop every Baphomet record.
	if ( defined($type) && $type eq 'baphomet' ) {
		return $self->_parse_baphomet( $json, \%opts );
	}

	# for the suricata/sagan/cape sources only alert events are stored;
	# anything else is skipped
	if ( !defined( $json->{event_type} ) || $json->{event_type} ne 'alert' ) {
		return undef;
	}

	# stable per-event handle; undef parts stringify to '' just as before
	my $event_id
		= sha256_base64( ( defined($instance) ? $instance : '' )
			. ( defined($host)                ? $host              : '' )
			. ( defined( $json->{timestamp} ) ? $json->{timestamp} : '' )
			. ( defined( $json->{flow_id} )   ? $json->{flow_id}   : '' )
			. ( defined( $json->{in_iface} )  ? $json->{in_iface}  : '' ) );

	if ( defined($type) && $type eq 'suricata' ) {
		return {
			instance            => $instance,
			host                => $host,
			timestamp           => $json->{timestamp},
			flow_id             => $json->{flow_id},
			event_id            => $event_id,
			in_iface            => $json->{in_iface},
			src_ip              => $json->{src_ip},
			src_port            => $json->{src_port},
			dest_ip             => $json->{dest_ip},
			dest_port           => $json->{dest_port},
			proto               => $json->{proto},
			app_proto           => $json->{app_proto},
			flow_pkts_toserver  => $json->{flow}{pkts_toserver},
			flow_bytes_toserver => $json->{flow}{bytes_toserver},
			flow_pkts_toclient  => $json->{flow}{pkts_toclient},
			flow_bytes_toclient => $json->{flow}{bytes_toclient},
			flow_start          => $json->{flow}{start},
			classification      => $json->{alert}{category},
			signature           => $json->{alert}{signature},
			gid                 => $json->{alert}{gid},
			sid                 => $json->{alert}{signature_id},
			rev                 => $json->{alert}{rev},
			raw                 => $opts{raw},
		};
	} elsif ( defined($type) && $type eq 'sagan' ) {
		return {
			instance       => $instance,
			instance_host  => $host,
			timestamp      => $json->{timestamp},
			event_id       => $event_id,
			flow_id        => $json->{flow_id},
			in_iface       => $json->{in_iface},
			src_ip         => $json->{src_ip},
			src_port       => $json->{src_port},
			dest_ip        => $json->{dest_ip},
			dest_port      => $json->{dest_port},
			proto          => $json->{proto},
			facility       => $json->{facility},
			host           => $json->{host},
			level          => $json->{level},
			priority       => $json->{priority},
			program        => $json->{program},
			xff            => $json->{xff},
			stream         => $json->{stream},
			classification => $json->{alert}{category},
			signature      => $json->{alert}{signature},
			gid            => $json->{alert}{gid},
			sid            => $json->{alert}{signature_id},
			rev            => $json->{alert}{rev},
			raw            => $opts{raw},
		};
	} elsif ( defined($type) && $type eq 'cape' ) {
		return $self->_parse_cape( $json, $instance, $host, $opts{raw} );
	}

	return undef;
} ## end sub parse_eve

# Pull a CAPEv2 detonation record apart into its cape_alerts row. Kept out of
# parse_eve only because the field-by-field fallbacks (cape_submit vs the
# sample-origin block vs row) are long. Faithful to the original run() body.
#
# A sample reaches CAPE either as a Suricata extract (suricata_extract_submit)
# or as a Lilith upload (lilith_cape_submit); the two are peers, only one is
# present, and cape_submit is always added on top by mojo_cape_submit. Both
# origin blocks are read the same way, so lilith_cape_submit is folded into the
# same fallbacks suricata_extract_submit already had.
#
# Args:
#
#   - $json :: the decoded CAPE record as a hash ref. Read for the origin
#     blocks (cape_submit, suricata_extract_submit, lilith_cape_submit), the
#     'row' block CAPE itself writes (id, started_on, completed_on, package,
#     target), fileinfo, http, malscore, and the flow tuple.
#   - $instance :: the instance name to record on the row, as configured for
#     this [eves.*].
#   - $host :: the host the instance runs on, stored as instance_host.
#   - $raw :: the original undecoded EVE line, stored verbatim in the raw jsonb
#     column.
#
# Returns: a hash ref keyed by cape_alerts column name, ready for
# insert_alert. Any field the record did not carry is undef, which the insert
# binds as SQL NULL. Never returns undef -- a record reaching here is already
# known to be a cape one.
#
#     my $row = $self->_parse_cape( $json, 'cape', 'sensor1', $line );
#     my $id  = $self->insert_alert( type => 'cape', row => $row );
sub _parse_cape {
	my ( $self, $json, $instance, $host, $raw ) = @_;

	my $ces = ref( $json->{cape_submit} ) eq 'HASH'             ? $json->{cape_submit}             : {};
	my $ses = ref( $json->{suricata_extract_submit} ) eq 'HASH' ? $json->{suricata_extract_submit} : {};
	my $lcs = ref( $json->{lilith_cape_submit} ) eq 'HASH'      ? $json->{lilith_cape_submit}      : {};

	# the submitted sample's name: most specific source first, then basename. A
	# Lilith upload carries the upload name as lilith_cape_submit.filename.
	my $target;
	if ( defined( $ces->{name} ) ) {
		$target = $ces->{name};
	} elsif ( defined( $ses->{name} ) ) {
		$target = $ses->{name};
	} elsif ( defined( $lcs->{filename} ) ) {
		$target = $lcs->{filename};
	} else {
		$target = $json->{row}{target};
	}
	if ( defined($target) ) {
		$target =~ s/^.*\///;
	}

	# hashes: cape_submit first, else whichever origin block is present
	my $md5    = $ces->{md5}    // $ses->{md5}    // $lcs->{md5};
	my $sha1   = $ces->{sha1}   // $ses->{sha1}   // $lcs->{sha1};
	my $sha256 = $ces->{sha256} // $ses->{sha256} // $lcs->{sha256};

	# slug preference is the other way round: the origin block first, as
	# cape_submit does not carry one
	my $slug = $ses->{slug} // $lcs->{slug} // $ces->{slug};

	my $size;
	if ( defined( $ces->{size} ) ) {
		$size = $ces->{size};
	} elsif ( defined( $json->{fileinfo} ) && defined( $json->{fileinfo}{size} ) ) {
		$size = $json->{fileinfo}{size};
	}

	return {
		instance         => $instance,
		target           => $target,
		instance_host    => $host,
		task             => $json->{row}{id},
		start            => $json->{row}{started_on},
		stop             => $json->{row}{completed_on},
		malscore         => $json->{malscore},
		subbed_from_ip   => $ces->{remote_ip},
		subbed_from_host => $ses->{host} // $lcs->{host},
		pkg              => $json->{row}{package},
		md5              => $md5,
		sha1             => $sha1,
		sha256           => $sha256,
		slug             => $slug,
		url              => ( defined( $json->{http} ) ? $json->{http}{url}      : undef ),
		url_hostname     => ( defined( $json->{http} ) ? $json->{http}{hostname} : undef ),
		proto            => $json->{proto},
		src_ip           => $json->{src_ip},
		src_port         => $json->{src_port},
		dest_ip          => $json->{dest_ip},
		dest_port        => $json->{dest_port},
		size             => $size,
		raw              => $raw,
	};
} ## end sub _parse_cape

# Pull a Baphomet judgment record (top-level eve_type "baphomet") apart into a
# baphomet_alerts row. Kept out of parse_eve for the same reason as _parse_cape:
# the shape has nothing in common with an IDS alert.
#
# The flow columns come from Baphomet's promoted vars -- src_ip, src_port,
# dest_ip, dest_port, and user (stored as username; "user" is reserved in
# Postgres and column names are interpolated unquoted into SQL elsewhere).
# src_ip falls back to the first entry of banishing, so a banish whose rule
# promoted no src_ip -- a subnet ban's CIDR, a resolved name's first address --
# still lands in the top talker / escalation / %INET machinery. As with the
# suricata/sagan/cape sources, only the scalar fields worth filtering, sorting,
# or grouping by are promoted to columns. The nested detail (subject_vars,
# subjects_crossed, banishing, attack, rule, found, marks_set, tracked, ...)
# stays in raw and is reached with raw->'...'.
#
# The promoted vars are lifted from rule-named capture vars, so a misauthored
# rule can put a non-IP or non-numeric value in them; those are stored as NULL
# rather than letting the inet/integer bind fail and lose the whole row.
#
# Baphomet has no flow identity, so event_id is derived rather than read: the
# base64 SHA256 of hostname + kur + timestamp + event_type + rule name +
# offender, where offender is the src_ip (after the banishing fallback), or a
# stable render of subject_vars when there is no ip -- so a subject-only
# verdict (a sighted on a username, say) still gets a distinct handle. The
# rule name comes out of the record even though rule itself is not a column.
#
# Args:
#
#   - $json :: the decoded EVE record as a hash ref, whose eve_type the caller
#     has already established is "baphomet". The keys read are event_type,
#     kur, hostname, timestamp, msg, category, severity, score, gid, sid, rev,
#     path, src_ip, src_port, dest_ip, dest_port, user, banishing,
#     subject_vars, ban_time, recidive, country, and the rule block.
#   - $opts :: a hash ref of what the record cannot supply on its own:
#       - instance :: the instance name to record, as configured for this
#         [eves.*]. Falls back to the record's kur when undef.
#       - host :: the host the instance runs on, used only when the record
#         carries no hostname of its own.
#       - raw :: the original undecoded EVE line, stored verbatim in the raw
#         jsonb column.
#
# Returns: a hash ref keyed by baphomet_alerts column name, ready for
# insert_alert. A field the record did not carry is undef, which the insert
# binds as SQL NULL.
#
# Returns undef instead, meaning "do not store this", for an event_type outside
# the six Baphomet emits (found, banish, noted, alert, sighting, sighted) or one
# this instance lists in baphomet_event_ignore.
#
#     my $row = $self->_parse_baphomet( $json,
#         { instance => 'baphomet', host => 'gate1', raw => $line } );
#     my $id = $self->insert_alert( type => 'baphomet', row => $row );
#
#     # an event type Baphomet does not emit is skipped rather than stored
#     $self->_parse_baphomet( { event_type => 'muttering' }, {} );
#     # undef
sub _parse_baphomet {
	my ( $self, $json, $opts ) = @_;

	my $event_type = $json->{event_type};
	return undef unless defined($event_type) && $BAPHOMET_EVENT_TYPES{$event_type};
	return undef if $self->{baphomet_event_ignore_map}{$event_type};

	# instance is the configured name, falling back to the record's kur; host is
	# the record's own hostname, falling back to the sensor host the caller passed
	my $instance = defined( $opts->{instance} ) ? $opts->{instance} : $json->{kur};
	my $host     = defined( $json->{hostname} ) ? $json->{hostname} : $opts->{host};

	# the flow source, falling back to what was banished when it is missing or
	# not an address (a usedns rule's src_ip var can carry a hostname);
	# banishing may carry a CIDR (subnet ban), which the inet column holds fine
	my $src_ip = _is_inet( $json->{src_ip} ) ? $json->{src_ip} : undef;
	if ( !defined($src_ip) && ref( $json->{banishing} ) eq 'ARRAY' && _is_inet( $json->{banishing}[0] ) ) {
		$src_ip = $json->{banishing}[0];
	}
	my $dest_ip = _is_inet( $json->{dest_ip} ) ? $json->{dest_ip} : undef;

	# offender is the ip when present, else the subjects render; it keeps the
	# derived event_id stable and distinct for a subject-only verdict
	my $rule_name = ref( $json->{rule} ) eq 'HASH' ? $json->{rule}{name} : undef;
	my $offender  = defined($src_ip)               ? $src_ip             : _baphomet_subjects( $json->{subject_vars} );

	my $identity
		= ( defined($host) ? $host : '' )
		. ( defined( $json->{kur} )       ? $json->{kur}       : '' )
		. ( defined( $json->{timestamp} ) ? $json->{timestamp} : '' )
		. ( defined($event_type)          ? $event_type        : '' )
		. ( defined($rule_name)           ? $rule_name         : '' )
		. ( defined($offender)            ? $offender          : '' );

	# Only bytes can be hashed, and a username may have characters that are not.
	# Text that would hash as it is is left alone, to keep the event_id it has
	# always had.
	if ( !utf8::downgrade( $identity, 1 ) ) {
		utf8::encode($identity);
	}
	my $event_id = sha256_base64($identity);

	return {
		instance       => $instance,
		host           => $host,
		timestamp      => $json->{timestamp},
		event_id       => $event_id,
		event_type     => $event_type,
		kur            => $json->{kur},
		path           => $json->{path},
		score          => $json->{score},
		signature      => $json->{msg},
		severity       => $json->{severity},
		classification => $json->{category},
		gid            => _baphomet_number( $json->{gid} ),
		sid            => _baphomet_number( $json->{sid} ),
		rev            => _baphomet_number( $json->{rev} ),
		src_ip         => $src_ip,
		src_port       => _baphomet_number( $json->{src_port} ),
		dest_ip        => $dest_ip,
		dest_port      => _baphomet_number( $json->{dest_port} ),
		username       => $json->{user},
		ban_time       => $json->{ban_time},
		recidive       => _baphomet_bool( $json->{recidive} ),
		country        => $json->{country},
		raw            => $opts->{raw},
	};
} ## end sub _parse_baphomet

# Check that a value is storable in a Postgres inet column: an IPv4 or IPv6
# address, optionally with a /prefix (a subnet ban's CIDR). What a sensor has for
# an address may be anything: Baphomet's src_ip/dest_ip are lifted from
# rule-named capture vars, and Sagan's xff comes from a header the client sends.
# A value failing this is stored as NULL rather than letting the insert die and
# lose the row. Plain function, not a method.
#
# Args:
#
#   - $value :: the candidate value; undef, a ref, or a non-address string all
#     fail.
#
# Returns: 1 when the value parses as an address or CIDR, 0 otherwise.
#
#     $src_ip = undef unless _is_inet($src_ip);
#
#     _is_inet('203.0.113.66');    # 1
#     _is_inet('65.49.1.0/24');    # 1
#     _is_inet('bad.example.com'); # 0
sub _is_inet {
	my ($value) = @_;

	return 0 if !defined($value) || ref($value);

	my ( $address, $prefix ) = split( m{/}, $value, 2 );
	return 0 unless defined($address) && $address ne '';

	my $family = $address =~ /:/ ? AF_INET6 : AF_INET;
	if ( defined($prefix) ) {
		return 0 unless $prefix =~ /^[0-9]{1,3}$/ && $prefix <= ( $family == AF_INET6 ? 128 : 32 );
	}

	return defined( inet_pton( $family, $address ) ) ? 1 : 0;
} ## end sub _is_inet

# Coerce a Baphomet numeric field (the promoted src_port/dest_port and the
# gid/sid/rev trio) for an integer column. Baphomet emits these as integers or
# null, but the ports are lifted from rule-named capture vars and ride through
# unchanged when non-numeric, so anything else becomes NULL rather than a
# failed bind. Plain function, not a method.
#
# Args:
#
#   - $value :: the decoded JSON value; expected a non-negative integer, but
#     tolerant of undef or any string.
#
# Returns: the value as a number when it is all digits, undef otherwise.
#
#     src_port => _baphomet_number( $json->{src_port} ),
sub _baphomet_number {
	my ($value) = @_;

	return undef if !defined($value) || ref($value) || $value !~ /^[0-9]+$/;
	return $value + 0;
}

# Render a record's subject_vars compactly and stably for the event_id hash:
# each var as var=value sorted by var name, joined with commas, a
# usedns-resolved value ({hostname, ip[]}) contributing its hostname. Only for
# the hash input -- never stored or displayed. Plain function, not a method.
#
# Args:
#
#   - $subject_vars :: the record's subject_vars hash ref (var name => captured
#     value, or => { hostname => ..., ip => [...] } where usedns resolved).
#     Tolerant of undef or a non-hash.
#
# Returns: the rendered string, '' when there is nothing to render.
#
#     _baphomet_subjects( { SRC => '1.2.3.4', USER => 'admin' } );
#     # 'SRC=1.2.3.4,USER=admin'
#
#     _baphomet_subjects( { SRC => { hostname => 'bad.example.com',
#                                    ip => ['192.0.2.72'] } } );
#     # 'SRC=bad.example.com'
sub _baphomet_subjects {
	my ($subject_vars) = @_;

	return '' unless ref($subject_vars) eq 'HASH';

	my @rendered;
	foreach my $var ( sort keys %{$subject_vars} ) {
		my $value = $subject_vars->{$var};
		if ( ref($value) eq 'HASH' ) {
			$value = $value->{hostname};
		}
		push( @rendered, $var . '=' . ( defined($value) && !ref($value) ? $value : '' ) );
	}

	return join( ',', @rendered );
} ## end sub _baphomet_subjects

# Coerce a Baphomet JSON boolean (a JSON::PP::Boolean, which stringifies to ''
# for false and would not bind as a Postgres boolean) to 1/0, leaving undef as
# SQL NULL. Plain function, not a method.
#
# Args:
#
#   - $value :: the decoded JSON value, normally a JSON::PP::Boolean object but
#     tolerant of a plain 0/1 or undef.
#
# Returns: 1 for true, 0 for false, undef when the field was absent -- so a
# record that never mentioned the flag stores NULL rather than false.
#
#     recidive => _baphomet_bool( $json->{recidive} ),
sub _baphomet_bool {
	my ($value) = @_;
	return undef unless defined $value;
	return $value ? 1 : 0;
}

=head2 insert_alert

Insert one parsed alert row into its table and return the new C<id>.

    my $id = $lilith->insert_alert(
        type => 'suricata',
        row  => $row,          # as returned by parse_eve
    );

Arguments.

    - type :: 'suricata', 'sagan', 'cape', or 'baphomet'. Required.

    - row :: Hash ref keyed by column name, the same keys as
      C<@{ $Lilith::alert_columns{$type} }>. Missing columns insert as NULL;
      keys outside the column set are ignored. Required.

The column list and INSERT are built from C<%Lilith::alert_columns> so callers (the
local EVE tailer in L</run> and L<Lilith::Receiver>) cannot drift from the
schema. Dies on DB failure.

A value its column can not hold is made to fit rather than losing the alert.
Text is cut to the size of the column, an integer out of range or an address
that is not one is stored as NULL, and NUL characters, which PostgreSQL can not
store, are removed. Other than the NULs, C<raw> still has what was cut.

=cut

sub insert_alert {
	my ( $self, %opts ) = @_;

	my $type = $opts{type};
	die 'no type given'          unless defined $type;
	die "unknown type '$type'"   unless $Lilith::alert_columns{$type};
	die 'row must be a hash ref' unless ref $opts{row} eq 'HASH';
	my $row = $opts{row};

	my @cols = @{ $Lilith::alert_columns{$type} };

	my $source      = Lilith::Schema->source( $Lilith::alert_table_for{$type}{source} );
	my %largest_for = ( integer => 2147483647, bigint => 9223372036854775807 );
	my @values;
	foreach my $column (@cols) {
		my $value       = $row->{$column};
		my $column_info = $source->column_info($column);
		my $data_type   = $column_info->{data_type};
		if ( defined($value) && $data_type eq 'jsonb' ) {

			# The driver encodes what it is given as UTF-8, so what is already that,
			# such as a line of a EVE file, has to be decoded or it ends up encoded
			# twice. This leaves text that is not UTF-8 bytes as it was.
			utf8::decode($value);

			# Matching escaped backslashes as well, and putting them back, is what
			# keeps the \\u0000 of a literal backslash and "u0000" from being taken
			# for a NUL.
			$value =~ s/(\\\\)|\\u0000/defined($1) ? $1 : ''/ge;
		} elsif ( defined($value) && $data_type eq 'varchar' ) {
			$value =~ s/\x00//g;
			$value = substr( $value, 0, $column_info->{size} );
		} elsif ( defined($value) && $largest_for{$data_type} && $value =~ /^-?[0-9]+$/ ) {
			$value = undef if abs($value) > $largest_for{$data_type};
		} elsif ( defined($value) && $data_type eq 'inet' ) {

			# Some devices pad a v4 address with zeros, 010.001.002.003 being
			# 10.1.2.3, which is fine by PostgreSQL but not by _is_inet.
			$value =~ s/(?<![0-9])0+(?=[0-9])//g if $value !~ /:/;
			$value = undef                       if !_is_inet($value);
		}
		push( @values, $value );
	} ## end foreach my $column (@cols)

	# this handle has RaiseError set, so a failed connect or INSERT actually
	# dies; both run() and the receiver depend on this sub dying rather than
	# quietly returning undef
	my $dbh = $self->_escalation_dbh;
	my $sql
		= 'insert into '
		. $Lilith::alert_table_for{$type}{table} . ' ( '
		. join( ', ', @cols )
		. ' ) VALUES ( '
		. join( ', ', ('?') x scalar(@cols) )
		. ' ) returning id;';
	my $sth = $dbh->prepare($sql);
	$sth->execute(@values);
	my ($id) = $sth->fetchrow_array;

	return $id;
} ## end sub insert_alert

=head2 run

Start processing. This method is not expected to return.

    $lilith->run(
                 files=>{
                        foo=>{
                              type=>'suricata',
                              instance=>'foo-pie',
                              eve=>'/var/log/suricata/alerts-pie.json',
                              },
                        'foo-lae'=>{
                                    type=>'sagan',
                                    eve=>'/var/log/sagan/alerts-lae.json',
                                    },
                        },
                 positions_file=>'/var/db/lilith/positions.json',
                );

The arguments are below.

    - files :: Hash of hashes, one for each instance. The keys of
               those are further below.

    - positions_file :: Optional. The JSON file to keep how far each
                        EVE file has been read in, so that the next run
                        carries on from there. Without it every run
                        starts at the end of each file.

The keys for each of the files are below.

    - type :: Either 'suricata', 'sagan', 'cape', or 'baphomet',
              depending on the type it is.

    - eve :: Path to the EVE file to read.

    - instance :: Instance name. If not specified the key
                  is used.

=cut

sub run {
	my ( $self, %opts ) = @_;

	# verify the DB is reachable before starting the tailers
	eval { $self->_escalation_dbh; };
	if ($@) {
		warn($@);
		log_drek( 'err', $@ );
	}

	# How far each EVE file has been read, by the key of its instance. What was
	# saved can not be trusted to be usable, in which case it is as if there was
	# nothing saved.
	my $positions_file = $opts{positions_file};
	my $positions      = {};
	if ( defined($positions_file) && -e $positions_file ) {
		eval {
			my $saved = decode_json( scalar( read_file($positions_file) ) );
			if ( ref($saved) ne 'HASH' || grep { ref($_) ne 'HASH' } values( %{$saved} ) ) {
				die( 'not a hash of hashes' . "\n" );
			}
			$positions = $saved;
		};
		if ($@) {
			my $message
				= 'Failed to read the positions file, "'
				. $positions_file
				. '"; starting at the end of each EVE file... '
				. $@;
			warn($message);
			log_drek( 'err', $message );
		}
	} ## end if ( defined($positions_file) && -e $positions_file)

	# so that a positions file that can not be written is logged when it starts
	# failing and not for every alert
	my $save_failing = 0;

	# process each file
	my $file_count = 0;
	foreach my $item_key ( keys( %{ $opts{files} } ) ) {
		my $item = $opts{files}->{$item_key};
		if ( !defined( $item->{instance} ) ) {
			warn( 'No instance name specified for ' . $item_key . ' so using that as the instance name' );
			$item->{instance} = $item_key;
		}

		# Skip malformed instances with a warning rather than dying, so one bad
		# entry does not take down monitoring of the valid ones. Logged as well as
		# warned, as STDERR is /dev/null once daemonized.
		if ( !defined( $item->{type} ) ) {
			my $message = 'No type specified for ' . $item->{instance} . '; skipping this instance';
			warn($message);
			log_drek( 'err', $message );
			next;
		} elsif ( !$Lilith::alert_table_for{ $item->{type} } ) {
			my $message
				= 'Type, '
				. $item->{type}
				. ', for instance '
				. $item->{instance}
				. ' is not a known type; skipping this instance';
			warn($message);
			log_drek( 'err', $message );
			next;
		}

		if ( !defined( $item->{eve} ) ) {
			my $message = 'No file specified for ' . $item->{instance} . '; skipping this instance';
			warn($message);
			log_drek( 'err', $message );
			next;
		}

		# create each POE session out for each EVE file we are following
		POE::Session->create(
			inline_states => {
				_start => sub {
					$_[HEAP]{tailor} = POE::Wheel::ExtendedFollowTail->new(
						Filename   => $_[HEAP]{eve},
						InputEvent => "got_log_line",
						ResetEvent => "save_positions",
						Positions  => $positions->{ $_[HEAP]{key} } // {},
					);
					$_[KERNEL]->call( $_[SESSION], "save_positions" );
				},
				# Called at the start, when a file is rotated or truncated, and
				# after each alert stored. Anything read since the last save is
				# then either not a alert, and harmless to read again, or one that
				# failed to insert, so nothing needs saving upon exit.
				save_positions => sub {
					if ( !defined($positions_file) ) {
						return;
					}
					$positions->{ $_[HEAP]{key} } = $_[HEAP]{tailor}->positions;
					eval { write_file( $positions_file, { atomic => 1 }, encode_json($positions) ); };
					if ( !$@ ) {
						$save_failing = 0;
					} elsif ( !$save_failing ) {
						$save_failing = 1;
						my $message = 'Failed to write the positions file, "' . $positions_file . '"... ' . $@;
						warn($message);
						log_drek( 'err', $message );
					}
				},
				got_log_line => sub {
					my $self = $_[HEAP]{self};
					my $json;
					eval { $json = decode_json( $_[ARG0] ) };
					if ($@) {
						return;
					}

					my $row;
					eval {
						$row = $self->parse_eve(
							type     => $_[HEAP]{type},
							json     => $json,
							instance => $_[HEAP]{instance},
							host     => $_[HEAP]{host},
							raw      => $_[ARG0],
						);
					};
					if ($@) {
						my $message = 'Failed to parse a alert... ' . $@;
						warn($message);
						log_drek( 'err', $message );
					}
					if ( !defined($row) ) {
						return;
					}

					# With the database unreachable, this waits here for it to come
					# back. Nothing more is read till then, so what is logged in the
					# meantime is still in the EVE files. An alert that fails twice with
					# the database reachable is one it will not take, so is given up on.
					my $waiting  = 0;
					my $failures = 0;
					while ( !eval { $self->insert_alert( type => $_[HEAP]{type}, row => $row ); 1; } ) {
						my $message = 'SQL INSERT issue... ' . $@;
						if ( eval { $self->_escalation_dbh; 1; } ) {
							$failures++;
							if ( $failures < 2 ) {
								next;
							}
							warn($message);
							log_drek( 'err', $message );
							return;
						}
						$failures = 0;
						if ( !$waiting ) {
							$waiting = 1;
							$message = $message . ' ...database unreachable; waiting for it';
							warn($message);
							log_drek( 'err', $message );
						}
						sleep(5);
					} ## end while ( !eval { $self->insert_alert( type => ...)})
					if ($waiting) {
						log_drek( 'info', 'database reachable again; carrying on' );
					}

					$_[KERNEL]->call( $_[SESSION], "save_positions" );
				},
			},
			heap => {
				key      => $item_key,
				eve      => $item->{eve},
				type     => $item->{type},
				host     => hostname,
				instance => $item->{instance},
				self     => $self,
			},
		);

	} ## end foreach my $item_key ( keys( %{ $opts{files} } ...))

	POE::Kernel->run;
} ## end sub run

1;
