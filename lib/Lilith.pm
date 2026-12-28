package Lilith;

use 5.006;
use strict;
use warnings;
use Sys::Hostname    qw( hostname );
use DBI              ();
use File::Slurp      qw( read_file );
use TOML::Tiny       qw( from_toml );
use Lilith::Schema   ();
use Lilith::DBUtil   qw( decode_json_text );
use Role::Tiny::With qw( with );

=head1 NAME

Lilith - Work with Suricata/Sagan EVE logs and PostgreSQL.

=head1 VERSION

Version 3.0.0

=cut

our $VERSION = '3.0.0';

# The alert tables, in the order they are shown in. The one place what is particular
# to each is kept, so a new table is added here and to %alert_columns.
#
# - key :: what everything else calls it, such as -t and the table a URL names.
# - label :: how it is shown.
# - table :: its table in PostgreSQL.
# - source :: its class under Lilith::Schema::Result.
# - time_column :: the column that windows of time go by. CAPE has no ingest
#   timestamp, so for it that is when the analysis finished, the closest it has.
# - shodan :: true if what Shodan knows of its addresses is of interest. Those of a
#   detonation describe whoever submitted it, so for CAPE it is not.
our @alert_tables = (
	{
		key         => 'suricata',
		label       => 'Suricata',
		table       => 'suricata_alerts',
		source      => 'SuricataAlert',
		time_column => 'timestamp',
		shodan      => 1,
	},
	{
		key         => 'sagan',
		label       => 'Sagan',
		table       => 'sagan_alerts',
		source      => 'SaganAlert',
		time_column => 'timestamp',
		shodan      => 1,
	},
	{
		key         => 'cape',
		label       => 'CAPE',
		table       => 'cape_alerts',
		source      => 'CapeAlert',
		time_column => 'stop',
		shodan      => 0,
	},
	{
		key         => 'baphomet',
		label       => 'Baphomet',
		table       => 'baphomet_alerts',
		source      => 'BaphometAlert',
		time_column => 'timestamp',
		shodan      => 1,
	},
);

# the same, by key
our %alert_table_for = map { $_->{key} => $_ } @alert_tables;

# Column order for each alert table, the single source of truth shared by
# parse_eve() (which returns a hash keyed by these names) and run() (which
# builds the INSERT and its bind list from them), so the two cannot drift.
our %alert_columns = (
	suricata => [
		qw(
			instance host timestamp flow_id event_id in_iface
			src_ip src_port dest_ip dest_port proto app_proto
			flow_pkts_toserver flow_bytes_toserver
			flow_pkts_toclient flow_bytes_toclient flow_start
			classification signature gid sid rev raw
		)
	],
	sagan => [
		qw(
			instance instance_host timestamp event_id flow_id in_iface
			src_ip src_port dest_ip dest_port proto facility host
			level priority program xff stream
			classification signature gid sid rev raw
		)
	],
	cape => [
		qw(
			instance target instance_host task start stop malscore
			subbed_from_ip subbed_from_host pkg md5 sha1 sha256 slug
			url url_hostname proto src_ip src_port dest_ip dest_port size raw
		)
	],
	baphomet => [
		qw(
			instance host timestamp event_id event_type kur path score
			signature severity classification gid sid rev
			src_ip src_port dest_ip dest_port username
			ban_time recidive country raw
		)
	],
);

# The alert classifications Suricata and Sagan emit, mapped to the short labels
# used where a full classification will not fit -- extend output, SNMP, and the
# like. Also the single source of truth for the classifications the web UI
# offers in its search filters (see the classifications helper in Lilith::Web),
# so a new classification means one edit here rather than one per consumer.
#
# The empty-string key is deliberate: a record whose classification is missing
# or empty still needs a label, and gets 'blankC'. Anything offering these for a
# human to pick from should skip it.
our %class_map = (
	'Not Suspicious Traffic'                                      => '!SusT',
	'Unknown Traffic'                                             => 'UnknownT',
	'Attempted Information Leak'                                  => '!IL',
	'Information Leak'                                            => 'IL',
	'Large Scale Information Leak'                                => 'LrgSclIL',
	'Attempted Denial of Service'                                 => 'ADoS',
	'Denial of Service'                                           => 'DoS',
	'Attempted User Privilege Gain'                               => 'AUPG',
	'Unsuccessful User Privilege Gain'                            => '!SucUsrPG',
	'Successful User Privilege Gain'                              => 'SucUsrPG',
	'Attempted Administrator Privilege Gain'                      => '!SucAdmPG',
	'Successful Administrator Privilege Gain'                     => 'SucAdmPG',
	'Decode of an RPC Query'                                      => 'DRPCQ',
	'Executable code was detected'                                => 'ExeCode',
	'A suspicious string was detected'                            => 'SusString',
	'A suspicious filename was detected'                          => 'SusFilename',
	'An attempted login using a suspicious username was detected' => '!LoginUser',
	'A system call was detected'                                  => 'Syscall',
	'A TCP connection was detected'                               => 'TCPconn',
	'A Network Trojan was detected'                               => 'NetTrojan',
	'A client was using an unusual port'                          => 'OddClntPrt',
	'Detection of a Network Scan'                                 => 'NetScan',
	'Detection of a Denial of Service Attack'                     => 'DOS',
	'Detection of a non-standard protocol or event'               => 'NS PoE',
	'Generic Protocol Command Decode'                             => 'GPCD',
	'access to a potentially vulnerable web application'          => 'PotVulWebApp',
	'Web Application Attack'                                      => 'WebAppAtk',
	'Misc activity'                                               => 'MiscActivity',
	'Misc Attack'                                                 => 'MiscAtk',
	'Generic ICMP event'                                          => 'GenICMP',
	'Inappropriate Content was Detected'                          => '!AppCont',
	'Potential Corporate Privacy Violation'                       => 'PotCorpPriVio',
	'Attempt to login by a default username and password'         => '!DefUserPass',
	'Targeted Malicious Activity was Detected'                    => 'TargetedMalAct',
	'Exploit Kit Activity Detected'                               => 'ExpKit',
	'Device Retrieving External IP Address Detected'              => 'RetrExtIP',
	'Domain Observed Used for C2 Detected'                        => 'C2domain',
	'Possibly Unwanted Program Detected'                          => 'PotUnwantedProg',
	'Successful Credential Theft Detected'                        => 'CredTheft',
	'Possible Social Engineering Attempted'                       => 'PosSocEng',
	'Crypto Currency Mining Activity Detected'                    => 'Mining',
	'Malware Command and Control Activity Detected'               => 'MalC2act',
	'Potentially Bad Traffic'                                     => 'PotBadTraf',
	'Unsuccessful Admin Privilege'                                => '!SucAdmPG',
	'Exploit Attempt'                                             => 'ExpAtmp',
	'Program Error'                                               => 'ProgErr',
	'Suspicious Command Execution'                                => 'SusProgExec',
	'Network event'                                               => 'NetEvent',
	'System event'                                                => 'SysEvent',
	'Configuration Change'                                        => 'ConfChg',
	'Spam'                                                        => 'Spam',
	'Attempted Access To File or Directory'                       => 'FoDAccAtmp',
	'Suspicious Traffic'                                          => 'SusT',
	'Configuration Error'                                         => 'ConfErr',
	'Hardware Event'                                              => 'HWevent',
	# Baphomet's category wordings not already covered above: its own log-side
	# classtypes, plus case variants where its classtype table capitalizes
	# differently than the Sagan/Suricata wording already listed
	'Access to a potentially vulnerable web application' => 'PotVulWebApp',
	'Traffic the Sensor Blocked'                         => 'Blocked',
	'Brute Force Attack'                                 => 'BruteForce',
	'Correlated Attack'                                  => 'CorrAtk',
	'Malware Activity Detected'                          => 'MalAct',
	'Network Event'                                      => 'NetEvent',
	'System Error'                                       => 'SysErr',
	'System Event'                                       => 'SysEvent',
	'Unsuccessful Administrator Privilege Gain'          => '!SucAdmPG',
	''                                                   => 'blankC',
);

# Every filter search() takes and what kind it is. search() builds its query from
# this, and the web and CLI pass on whatever is named here.
#
# - address :: a inet column of the same name.
# - number :: a numeric column of the same name.
# - string :: a text column, of the same name other than for class.
# - other :: has code of its own in search().
# - subjects :: as other, but a value may have commas in it.
#
# All but string and subjects take comma separated values.
our %search_filters = (
	( map { $_ => 'address' } qw( src_ip dest_ip subbed_from_ip ) ),
	( map { $_ => 'number' } qw( src_port dest_port gid sid rev id size malscore task ) ),
	(
		map { $_ => 'string' }
			qw( host instance_host instance class signature app_proto proto in_iface
			event_id md5 sha1 sha256 url url_hostname slug pkg subbed_from_host
			event_type username target )
	),
	(
		map { $_ => 'other' }
			qw( ip port src_locality dest_locality cve
			shodan_src_tag shodan_src_known shodan_src_cvss shodan_src_cve_match
			shodan_dest_tag shodan_dest_known shodan_dest_cvss shodan_dest_cve_match )
	),
	subjects => 'subjects',
);

# Most of the methods are in these, one for each area. What is left here is what they
# share and what does not belong to any of them.
with qw(
	Lilith::Role::AutoEscalation
	Lilith::Role::Dashboards
	Lilith::Role::Escalation
	Lilith::Role::Ingest
	Lilith::Role::LookupCaches
	Lilith::Role::ReceiverKeys
	Lilith::Role::Search
);

=head1 SYNOPSIS

    use Lilith;

    my $config = Lilith->read_config('/usr/local/etc/lilith.toml');
    my $lilith = Lilith->new( %{$config} );

    # what alerted from or to an address in the last hour
    my $alerts = $lilith->search(
        table           => 'suricata',
        ip              => '192.0.2.10',
        go_back_minutes => 60,
    );

    # Follow the EVE files, storing the alerts in them. The instances are under
    # [eves.*] in the config, keyed by name. This does not return.
    $lilith->run( files => $config->{eves} );

=head1 METHODS

Most of the methods are documented along with the code for them, in the below.

- L<Lilith::Role::AutoEscalation> :: Auto escalation rules and running them.

- L<Lilith::Role::Dashboards> :: The saved dashboards.

- L<Lilith::Role::Escalation> :: Escalation targets and escalating to them.

- L<Lilith::Role::Ingest> :: Reading EVE records and storing them, including
  C<run>.

- L<Lilith::Role::LookupCaches> :: What is cached from Shodan and CVEDB.

- L<Lilith::Role::ReceiverKeys> :: The API keys of the receiver.

- L<Lilith::Role::Search> :: Searching the alert tables.

The rest are below.

=head2 new

Initiates it.

    my $lilith=Lilith->new(
                           dsn=>$toml->{dsn},
                           user=>$toml->{user},
                           pass=>$toml->{pass},
                          );

The args taken by this are as below.

    - dsn :: The DSN to use for with DBI.

    - suricata :: Name of the table for Suricata alerts.
      Default :: suricata_alerts

    - user :: Name for use with DBI for the DB connection.
      Default :: lilith

    - pass :: pass for use with DBI for the DB connection.
      Default :: undef

    - sid_ignore :: Array of SIDs to ignore for Suricata and Sagan
                    for the extend.
      Default :: undef

    - class_ignore :: Array of classes to ignore for the
                      extend for Suricata and Sagan
      Default :: undef

    - suricata_sid_ignore :: Array of SIDs to ignore for Suricata
                             for the extend.
      Default :: undef

    - suricata_class_ignore :: Array of classes to ignore for the
                               extend for Suricata.
      Default :: undef

    - sagan_sid_ignore :: Array of SIDs to ignore for Sagan for
                          the extend.
      Default :: undef

    - sagan_class_ignore :: Array of classes to ignore for the
                            extend for Sagan.
      Default :: undef

    - escalation_type_namespaces :: Array of additional namespaces to
                                    search for escalation type modules,
                                    searched after Lilith::Escalate::Type.
      Default :: []

=cut

sub new {
	my ( $class, %opts ) = @_;

	if ( !defined( $opts{dsn} ) ) {
		die('"dsn" is not defined');
	}

	if ( !defined( $opts{user} ) ) {
		$opts{user} = 'lilith';
	}

	foreach my $ignore_option (
		qw(sid_ignore class_ignore suricata_sid_ignore suricata_class_ignore sagan_sid_ignore sagan_class_ignore))
	{
		if ( !defined( $opts{$ignore_option} ) ) {
			$opts{$ignore_option} = [];
		} elsif ( ref( $opts{$ignore_option} ) ne 'ARRAY' ) {
			$opts{$ignore_option} = [ $opts{$ignore_option} ];
		}
	}

	foreach my $array_option (qw(baphomet_event_ignore escalation_type_namespaces)) {
		if ( ref( $opts{$array_option} ) ne 'ARRAY' ) {
			$opts{$array_option} = [];
		}
	}

	my $self = {
		escalation_type_namespaces => $opts{escalation_type_namespaces},
		sid_ignore                 => $opts{sid_ignore},
		suricata_sid_ignore        => $opts{suricata_sid_ignore},
		sagan_sid_ignore           => $opts{sagan_sid_ignore},
		class_ignore               => $opts{class_ignore},
		suricata_class_ignore      => $opts{suricata_class_ignore},
		sagan_class_ignore         => $opts{sagan_class_ignore},
		baphomet_event_ignore      => $opts{baphomet_event_ignore},
		dsn                        => $opts{dsn},
		user                       => $opts{user},
		pass                       => $opts{pass},
		debug                      => $opts{debug},
		# a copy so an instance cannot mutate the package default out from under
		# the other consumers of %Lilith::class_map
		class_map      => {%class_map},
		lc_class_map   => {},
		snmp_class_map => {},
	};
	bless $self, $class;

	my @keys = keys( %{ $self->{class_map} } );
	foreach my $key (@keys) {
		my $lc_key = lc($key);
		$self->{lc_class_map}{$lc_key}   = $self->{class_map}{$key};
		$self->{snmp_class_map}{$lc_key} = $self->{class_map}{$key};
		$self->{snmp_class_map}{$lc_key} =~ s/^\!/not\_/;
		$self->{snmp_class_map}{$lc_key} =~ s/\ /\_/g;
	}

	# O(1) lookup of the baphomet event types to skip on ingest
	$self->{baphomet_event_ignore_map} = { map { $_ => 1 } @{ $self->{baphomet_event_ignore} } };

	return $self;
} ## end sub new

=head2 read_config

Reads the config file and returns it as a hash ref. A class method, as what it
returns has everything L</new> takes, along with the settings for everything else.

    my $config = Lilith->read_config('/usr/local/etc/lilith.toml');
    my $lilith = Lilith->new( %{$config} );

Takes the file to read. The default is the C<LILITH_CONFIG> environment variable, or
C</usr/local/etc/lilith.toml> if that is not set.

Dies if the file does not exist, can not be read, is empty, or is not valid TOML.

=cut

sub read_config {
	my ( $class, $file ) = @_;

	if ( !defined($file) ) {
		$file = $ENV{LILITH_CONFIG} // '/usr/local/etc/lilith.toml';
	}

	if ( !-f $file ) {
		die( 'Config file "' . $file . '" does not exist' . "\n" );
	}

	# read_file dies if it can not read it, so this is only for it being empty
	my $raw = read_file($file) or die( 'Config file "' . $file . '" is empty' . "\n" );

	my ( $config, $error ) = from_toml($raw);
	if ( !$config ) {
		die( 'Error parsing config file "' . $file . '"... ' . $error );
	}

	return $config;
} ## end sub read_config

=head2 extend

	my $return=$lilith->extend(
		                       go_back_minutes=>5,
	                          );

Alerts matching the C<sid_ignore> and C<class_ignore> options of L</new>, or
the ones of those just for Suricata or Sagan, are left out of every count. A
class may be given by its full name, in any case, or by its short one as
C<get_short_class> returns it, which has to match exactly.

If the database can not be reached or a query fails, C<error> in what is
returned is 1 and C<errorString> says why. The counts are then not to be
trusted.

=cut

sub extend {
	my ( $self, %opts ) = @_;

	if ( !defined( $opts{go_back_minutes} ) ) {
		$opts{go_back_minutes} = 5;
	} elsif ( $opts{go_back_minutes} !~ /^[0-9]+$/ ) {

		# interpolated into the interval below, so it must really be a number
		die( '"' . $opts{go_back_minutes} . '" for go_back_minutes is not numeric' );
	}

	#
	# basic initial stuff
	#

	# librenms return hash
	my $to_return = {
		data => {
			totals             => { total => 0, },
			sagan_instances    => {},
			suricata_instances => {},
			sagan_totals       => { total => 0, },
			suricata_totals    => { total => 0, },
		},
		version     => 1,
		error       => '0',
		errorString => '',
	};

	#
	# Do the search in eval incase of failure
	#

	# The suricata and sagan sides only differ by table and by which column
	# holds the local hostname, so both the fetch and the aggregation below run
	# through the same loop.
	my %host_column_for      = ( suricata => 'host', sagan => 'instance_host' );
	my %found_rows_by_daemon = ( suricata => [], sagan => [] );
	eval {
		# DBI warns of errors as well as dying of them. What is returned already
		# says what went wrong, and snmpd may mix STDERR in with the output.
		local $SIG{__WARN__} = $self->{debug} ? $SIG{__WARN__} : sub { };

		my $dbh = $self->_escalation_dbh;

		my $hostname = hostname;

		foreach my $daemon ( 'suricata', 'sagan' ) {
			my $sql
				= 'select * from '
				. $alert_table_for{$daemon}{table}
				. " where timestamp >= CURRENT_TIMESTAMP - interval '"
				. $opts{go_back_minutes}
				. " minutes' and "
				. $host_column_for{$daemon} . " ='"
				. $hostname . "';";

			if ( $self->{debug} ) {
				warn( 'SQL search "' . $sql . '"' );
			}
			my $sth = $dbh->prepare($sql);
			$sth->execute();
			$found_rows_by_daemon{$daemon} = $sth->fetchall_arrayref( {} );
		} ## end foreach my $daemon ( 'suricata', 'sagan' )
	};
	if ($@) {
		$to_return->{error}       = 1;
		$to_return->{errorString} = $@;
	}

	foreach my $daemon ( 'suricata', 'sagan' ) {
		my $totals_key    = $daemon . '_totals';
		my $instances_key = $daemon . '_instances';

		my %ignored_sid        = map { $_ => 1 } ( @{ $self->{sid_ignore} }, @{ $self->{ $daemon . '_sid_ignore' } } );
		my @ignored_classes    = ( @{ $self->{class_ignore} }, @{ $self->{ $daemon . '_class_ignore' } } );
		my %ignored_class      = map { lc($_) => 1 } @ignored_classes;
		my %ignored_short_name = map { $_     => 1 } @ignored_classes;

		foreach my $row ( @{ $found_rows_by_daemon{$daemon} } ) {
			next if defined( $row->{sid} ) && $ignored_sid{ $row->{sid} };
			next if defined( $row->{classification} ) && $ignored_class{ lc( $row->{classification} ) };
			next if $ignored_short_name{ $self->get_short_class( $row->{classification} ) };

			$to_return->{data}{totals}{total}++;
			$to_return->{data}{$totals_key}{total}++;
			my $snmp_class = $self->get_short_class_snmp( $row->{classification} );
			if ( !defined( $to_return->{data}{totals}{$snmp_class} ) ) {
				$to_return->{data}{totals}{$snmp_class} = 1;
			} else {
				$to_return->{data}{totals}{$snmp_class}++;
			}
			if ( !defined( $to_return->{data}{$totals_key}{$snmp_class} ) ) {
				$to_return->{data}{$totals_key}{$snmp_class} = 1;
			} else {
				$to_return->{data}{$totals_key}{$snmp_class}++;
			}
			if ( !defined( $to_return->{data}{$instances_key}{ $row->{instance} } ) ) {
				$to_return->{data}{$instances_key}{ $row->{instance} } = { total => 0 };
			}
			$to_return->{data}{$instances_key}{ $row->{instance} }{total}++;
			if ( !defined( $to_return->{data}{$instances_key}{ $row->{instance} }{$snmp_class} ) ) {
				$to_return->{data}{$instances_key}{ $row->{instance} }{$snmp_class} = 1;
			} else {
				$to_return->{data}{$instances_key}{ $row->{instance} }{$snmp_class}++;
			}
		} ## end foreach my $row ( @{ $found_rows_by_daemon{$daemon...}})
	} ## end foreach my $daemon ( 'suricata', 'sagan' )

	return $to_return;
} ## end sub extend

=head2 get_short_class

Get SNMP short class name for a class.

    my $short_class_name=$lilith->get_short_class($class);

=cut

sub get_short_class {
	my ( $self, $class ) = @_;

	if ( !defined($class) ) {
		return ('undefC');
	}

	if ( defined( $self->{lc_class_map}->{ lc($class) } ) ) {
		return $self->{lc_class_map}->{ lc($class) };
	}

	return ('unknownC');
} ## end sub get_short_class

=head2 get_short_class_snmp

Get SNMP short class name for a class. This
is the same as the short class name, but with /^\!/
replaced with 'not_'.

    my $snmp_class_name=$lilith->get_short_class_snmp($class);

=cut

sub get_short_class_snmp {
	my ( $self, $class ) = @_;

	if ( !defined($class) ) {
		return ('undefC');
	}

	if ( defined( $self->{snmp_class_map}->{ lc($class) } ) ) {
		return $self->{snmp_class_map}->{ lc($class) };
	}

	return ('unknownC');
} ## end sub get_short_class_snmp

=head2 get_short_class_snmp_list

Gets a list of short SNMP class names, each the once. undefC and unknownC come
first and the rest are sorted.

    my $snmp_classes=$lilith->get_short_class_snmp_list;

    foreach my $item (@{ $snmp_classes }){
        print $item."\n";
    }

=cut

sub get_short_class_snmp_list {
	my ($self) = @_;

	# several classes may share a short name
	my %names = map { $_ => 1 } values( %{ $self->{snmp_class_map} } );

	return [ 'undefC', 'unknownC', sort( keys(%names) ) ];
} ## end sub get_short_class_snmp_list

# Dies if the passed table name is not one of the known alert table types. The
# short type picks both the DBIx::Class result class and the real table name, so
# this is the gate that keeps a request parameter from reaching either.
#
# Args:
#
#   - $table :: the short table type -- 'suricata', 'sagan', 'cape', or
#     'baphomet'. Unlike Lilith::Stats::_table there is no defaulting here;
#     callers that want one apply it themselves.
#
# Returns: the table type as a string, unchanged, so it can be used inline.
# Dies naming it, or 'undef' when nothing was passed, and the known ones otherwise.
#
#     $self->_validate_table( $opts{table} ) if defined( $opts{table} );
sub _validate_table {
	my ( $self, $table ) = @_;

	if ( !defined($table) || !$alert_table_for{$table} ) {
		die(      '"'
				. ( defined($table) ? $table : 'undef' )
				. '" is not a known table type; valid: '
				. join( ', ', map { $_->{key} } @alert_tables ) );
	}

	return $table;
} ## end sub _validate_table

# Decodes a jsonb column into a hash ref. DBD::Pg may hand jsonb back already
# inflated or as JSON text depending on how the row was fetched; both are
# accepted so callers need not care which. Used for every jsonb-holding column
# read: an auto escalation's rule, an escalation target's config, and
# the shodan/cvedb caches' raw responses.
#
# Args:
#
#   - $value :: the column as read from the database -- a hash ref (already
#     inflated), a JSON string, or undef.
#
# Returns: the decoded hash ref. Undecodable or missing JSON returns an empty
# hash ref rather than dying, so one corrupt row cannot stop a whole run; a
# rule with no match tree simply never fires, and a target with a corrupt
# config fails at send time with a missing-field error from its type instead
# of taking down whatever listed it.
#
#     my $rule = $self->_decode_jsonb_hash( $row->{rule} );
sub _decode_jsonb_hash {
	my ( $self, $value ) = @_;

	return $value if ref($value) eq 'HASH';

	my $decoded = decode_json_text($value);

	return ref($decoded) eq 'HASH' ? $decoded : {};
} ## end sub _decode_jsonb_hash

# A raw DBI handle on this object's connection details, for the parts that talk
# to the database directly rather than through DBIx::Class -- escalation, auto
# escalation, the receiver keys, and the dashboards. Named for escalation
# because that is what first needed it; it has since become the general handle
# for the hand written SQL in here. Shared through connect_cached so the ingest
# daemon does not open a connection per statement.
#
# The PID is part of what the handle is cached by, so a forked child, such as a
# web subprocess, connects for itself. Using the parent's connection from both
# mixes up their results. Lilith::DBUtil::connect_cached_dbh passes the same
# attributes, so within a process the two share the one connection.
#
# Do not call this, or anything that does such as search, between a begin_work and
# its commit. DBI turns AutoCommit back on each time the handle is asked for, which
# commits what has been done so far. Get the handle first and stick to that.
#
# Args: none.
#
# Returns: a DBI database handle with RaiseError set, so a failed statement
# dies rather than returning undef. Dies with 'DBI->connect_cached failure... '
# and the DBI error when the database cannot be reached.
#
#     my $dbh = $self->_escalation_dbh;
#     $dbh->prepare('delete from receiver_apikeys where id = ?;')->execute($id);
sub _escalation_dbh {
	my ($self) = @_;

	my $dbh;
	eval {
		$dbh = DBI->connect_cached( $self->{dsn}, $self->{user}, $self->{pass},
			{ RaiseError => 1, private_lilith_pid => $$ } );
	};
	if ( $@ || !$dbh ) {
		die( 'DBI->connect_cached failure... ' . $@ );
	}

	return $dbh;
} ## end sub _escalation_dbh

=head2 job_lock

Claims a job that only one process may be doing at a time, for the commands run
from a timer. Returns 1 if it got it and 0 if another process has it, with out
waiting for it.

    if ( !$lilith->job_lock('shodan_cache') ) {
        die('another run is still going');
    }
    # ... do the job
    $lilith->job_unlock('shodan_cache');

Takes the name of the job, one of C<auto_escalate>, C<shodan_cache>, or
C<cvedb_cache>, and dies on any other.

It is a PostgreSQL advisory lock, so it holds for everything using the same
database, whatever machine that is on. It goes away with the connection, so a
process that dies does not leave it held.

=cut

# The number each lock is known to PostgreSQL by. They mean nothing; each only
# has to stay the same and be used for nothing else.
my %JOB_LOCK_ID = ( auto_escalate => 5150666, shodan_cache => 5150667, cvedb_cache => 5150668 );

sub job_lock {
	my ( $self, $job ) = @_;

	die( '"' . ( $job // 'undef' ) . '" is not a known job' ) unless defined($job) && $JOB_LOCK_ID{$job};

	my ($locked)
		= $self->_escalation_dbh->selectrow_array( 'select pg_try_advisory_lock(?);', undef, $JOB_LOCK_ID{$job} );
	return $locked ? 1 : 0;
} ## end sub job_lock

=head2 job_unlock

Lets go of what L</job_lock> claimed. The connection is shared and outlives any
one job, so this has to be called once done unless the process is about to exit.

    $lilith->job_unlock('shodan_cache');

=cut

sub job_unlock {
	my ( $self, $job ) = @_;

	# if this fails, the connection is gone and the lock with it
	eval { $self->_escalation_dbh->do( 'select pg_advisory_unlock(?);', undef, $JOB_LOCK_ID{$job} ); };
	return;
}

=head2 stats

    my $stats = $lilith->stats;

Returns a L<Lilith::Stats> object built from this object's connection details,
for the dashboard's aggregation queries.

=cut

sub stats {
	my ($self) = @_;
	require Lilith::Stats;
	return Lilith::Stats->new( lilith => $self );
}

=head2 alert_ips

The distinct addresses named by the alerts ingested in a window, from every
alert table's C<src_ip> and C<dest_ip>. What C<lilith shodan_cache> works
through.

Distinct across the whole set rather than per table, so an address on five
hundred alerts is one entry -- the caller is about to do something per address
that costs a network round trip.

Takes:

- C<go_back_seconds> :: how far back to read. C<0> means no time bound at all,
  for a first pass over a database that has been running a while. Default 180.
- C<tables> :: array ref of which alert tables to read, from C<suricata>,
  C<sagan>, C<cape>, and C<baphomet>. All four by default.

Returns an array ref of addresses as strings, sorted, with any netmask stripped
so they compare against what C<shodan_cache> stores. Dies on an unknown table
name or a non-numeric window.

    my $ips = $lilith->alert_ips( go_back_seconds => 900 );

=cut

sub alert_ips {
	my ( $self, %opts ) = @_;

	my $seconds = defined $opts{go_back_seconds} ? $opts{go_back_seconds} : 180;
	die( '"' . $seconds . '" for go_back_seconds is not numeric' ) if $seconds !~ /^[0-9]+$/;

	my @tables = ref $opts{tables} eq 'ARRAY' && @{ $opts{tables} } ? @{ $opts{tables} } : keys(%alert_table_for);
	for my $table (@tables) {
		$self->_validate_table($table);
	}

	my $dbh = $self->_escalation_dbh;

	my %ips;
	for my $table ( sort @tables ) {
		# CAPE is windowed on its completion time rather than an ingest time,
		# the same as everywhere else that reads it -- and that time can lag,
		# which is the reason to run this with a window wider than its interval.
		my $alert_table = $alert_table_for{$table}{table};
		my $time_column = $alert_table_for{$table}{time_column};

		# host() strips any netmask, so the values line up with the keys
		# shodan_cache holds. Both columns in one pass over the window.
		my $sql
			= 'select distinct host(ip) as ip from ('
			. ' select src_ip as ip from '
			. $alert_table
			. ' where src_ip is not null'
			. ( $seconds ? ' and ' . $time_column . ' >= now() - (? || \' seconds\')::interval' : '' )
			. ' union all select dest_ip as ip from '
			. $alert_table
			. ' where dest_ip is not null'
			. ( $seconds ? ' and ' . $time_column . ' >= now() - (? || \' seconds\')::interval' : '' )
			. ' ) as both_ends;';

		foreach
			my $row ( @{ $dbh->selectall_arrayref( $sql, { Slice => {} }, $seconds ? ( $seconds, $seconds ) : () ) } )
		{
			$ips{ $row->{ip} } = 1 if defined $row->{ip} && $row->{ip} ne '';
		}
	} ## end for my $table ( sort @tables )

	return [ sort keys %ips ];
} ## end sub alert_ips

=head2 prune

Deletes alerts older than a number of days from the alert tables. Backs
C<lilith prune>.

Each table goes by its usual time column (C<stop> for cape, C<timestamp> for
the rest). A cape row with no C<stop>, from an analysis that never finished,
goes by its C<start> instead. Rows with no time at all are kept, since
nothing says how old they are. The escalations table is left alone, so the
history of what was escalated outlives the alerts themselves.

The cutoff is worked out once at the start, so every table and batch uses the
same one. Rows are deleted C<batch_size> at a time, each batch its own
statement, so a first run on a large table does not hold one long
transaction.

Once everything is deleted, each pruned table is vacuumed and analyzed, which
makes the space reusable and refreshes the row estimates L</db_size> reports.
This happens even when nothing was old enough to delete. It is a plain
C<VACUUM>, so searches and ingest carry on while it runs, but the files on
disk seldom shrink. A table the database role may not vacuum is skipped, and
one that fails to vacuum does not stop the others.

Takes:

- C<days> :: how many days of alerts to keep. A positive integer; required.
- C<tables> :: array ref of table types to prune. Defaults to all of them:
  suricata, sagan, cape, baphomet.
- C<dry_run> :: when true, count what would be deleted and delete nothing.
- C<batch_size> :: rows per delete statement. Default 10000.
- C<vacuum> :: whether to vacuum afterwards. Default true. A dry run never
  does.

Returns a hash ref with C<cutoff>, the cutoff timestamp as PostgreSQL printed
it, and C<tables>, a hash ref of table type to the number of rows deleted (or
that would be, on a dry run). C<vacuum> is a hash ref of table type to
C<done>, C<skipped>, or C<failed>, and C<vacuum_errors> one of table type to
the error for those that failed. Both are empty when nothing was to be
vacuumed.

Dies on a C<days> that is not a positive integer, an unknown table type, or if
the database cannot be reached or a delete fails. A failed vacuum is returned
rather than died on, since the rows are already gone by then.

    my $pruned = $lilith->prune( days => 30, tables => [ 'suricata', 'cape' ] );
    # { cutoff        => '2026-11-14 03:17:00.123+00',
    #   tables        => { suricata => 81234, cape => 2 },
    #   vacuum        => { suricata => 'done', cape => 'done' },
    #   vacuum_errors => {} }

=cut

sub prune {
	my ( $self, %opts ) = @_;

	my $days = defined $opts{days} ? $opts{days} : '';
	die( '"' . $days . '" for days is not a positive integer' ) if $days !~ /^[0-9]+$/ || $days == 0;

	my $batch_size = defined $opts{batch_size} ? $opts{batch_size} : 10000;
	die( '"' . $batch_size . '" for batch_size is not a positive integer' )
		if $batch_size !~ /^[0-9]+$/ || $batch_size == 0;

	my @tables = ref $opts{tables} eq 'ARRAY' && @{ $opts{tables} } ? @{ $opts{tables} } : keys(%alert_table_for);
	for my $table (@tables) {
		$self->_validate_table($table);
	}

	my $dbh = $self->_escalation_dbh;

	my ($cutoff) = $dbh->selectrow_array( q{select now() - (? || ' days')::interval;}, undef, $days );

	my %removed;
	for my $table ( sort @tables ) {
		my $alert_table = $alert_table_for{$table}{table};
		my $time_column = $alert_table_for{$table}{time_column};
		my $older       = $time_column . ' < ?::timestamptz';
		my @bind        = ($cutoff);
		if ( $table eq 'cape' ) {
			$older = '( stop < ?::timestamptz or ( stop is null and start < ?::timestamptz ) )';
			@bind  = ( $cutoff, $cutoff );
		}

		if ( $opts{dry_run} ) {
			( $removed{$table} )
				= $dbh->selectrow_array( 'select count(*) from ' . $alert_table . ' where ' . $older . ';',
					undef, @bind );
			$removed{$table} += 0;
			next;
		}

		# Each batch is its own statement under AutoCommit, so locks are held
		# and dead rows built up one batch at a time. A short batch means the
		# table has nothing older left.
		my $sth
			= $dbh->prepare( 'delete from '
				. $alert_table
				. ' where id in ( select id from '
				. $alert_table
				. ' where '
				. $older
				. ' limit ? );' );
		$removed{$table} = 0;
		while (1) {
			my $deleted = $sth->execute( @bind, $batch_size ) + 0;
			$removed{$table} += $deleted;
			last if $deleted < $batch_size;
		}
	} ## end for my $table ( sort @tables )

	my %vacuum;
	my %vacuum_errors;
	my $vacuum_wanted = defined $opts{vacuum} ? $opts{vacuum} : 1;
	if ( $vacuum_wanted && !$opts{dry_run} ) {

		# PostgreSQL only warns when the role may not vacuum a table, so ask
		# first. The database owner always may. Otherwise it takes owning the
		# table, or from version 17 on, the MAINTAIN privilege.
		my $table_check
			= $dbh->{pg_server_version} >= 170000
			? q{has_table_privilege( c.oid, 'MAINTAIN' )}
			: q{pg_has_role( c.relowner, 'USAGE' )};
		my $may_vacuum_sql
			= q{select pg_has_role( d.datdba, 'USAGE' ) or }
			. $table_check
			. q{ from pg_class c, pg_database d
			     where c.oid = ?::regclass and d.datname = current_database();};

		# Errors are handed back to the caller, so DBI need not print them too.
		local $dbh->{PrintError} = 0;

		for my $table ( sort keys %removed ) {
			eval {
				my ($may_vacuum) = $dbh->selectrow_array( $may_vacuum_sql, undef, $alert_table_for{$table}{table} );
				if ($may_vacuum) {
					$dbh->do( 'vacuum (analyze) ' . $alert_table_for{$table}{table} . ';' );
				}
				$vacuum{$table} = $may_vacuum ? 'done' : 'skipped';
				1;
			} or do {
				$vacuum{$table}        = 'failed';
				$vacuum_errors{$table} = $@;
			};
		} ## end for my $table ( sort keys %removed )
	} ## end if ( $vacuum_wanted && !$opts{dry_run} )

	return {
		cutoff        => $cutoff,
		tables        => \%removed,
		vacuum        => \%vacuum,
		vacuum_errors => \%vacuum_errors,
	};
} ## end sub prune

=head2 db_size

Reports how much space each table takes, and the database as a whole. Backs
C<lilith db_size>. Reads only.

Covers every table on the connection's search path, so the migration
bookkeeping table is listed along with Lilith's own.

Takes:

- C<exact> :: when true, count the rows of each table. That reads every table
  through, so it is slow on large ones. Default is PostgreSQL's estimate, which
  is as of the last vacuum or analyze.

Returns a hash ref:

    {
      database_bytes => 5368709120,    # includes the system catalogs
      exact          => 0,             # 1 when the rows were counted
      tables         => [              # largest total first
        {
          name        => 'suricata_alerts',
          rows        => 1204331,      # undef when there is no estimate yet
          dead_rows   => 5120,         # always an estimate
          table_bytes => 4194304000,   # with TOAST, where large raw values go
          index_bytes => 734003200,
          total_bytes => 4928307200,
        },
        ...
      ],
    }

Dead rows are deleted or replaced ones whose space has not been reclaimed yet.

Dies if the database cannot be reached, or with C<exact> if a table may not be
read.

    my $sizes = $lilith->db_size;
    print $sizes->{tables}[0]{name} . " is the largest table\n";

=cut

sub db_size {
	my ( $self, %opts ) = @_;

	my $dbh = $self->_escalation_dbh;

	# An empty file means no rows whatever the estimate says. Otherwise a
	# negative reltuples, or no pages as of the last vacuum or analyze, means
	# there is no estimate to go by: PostgreSQL 14 and up use the former for a
	# table never looked at, older versions the latter.
	my $tables = $dbh->selectall_arrayref(
		q{select c.relname as name,
		         c.oid::regclass::text as quoted_name,
		         case when pg_relation_size(c.oid) = 0 then 0
		              when c.reltuples < 0 or c.relpages = 0 then null
		              else c.reltuples::bigint
		         end as estimated_rows,
		         pg_stat_get_dead_tuples(c.oid) as dead_rows,
		         pg_table_size(c.oid) as table_bytes,
		         pg_indexes_size(c.oid) as index_bytes,
		         pg_total_relation_size(c.oid) as total_bytes
		  from pg_class c
		  join pg_namespace n on n.oid = c.relnamespace
		  where c.relkind = 'r'
		    and pg_table_is_visible(c.oid)
		    and n.nspname not in ( 'pg_catalog', 'information_schema' )
		  order by total_bytes desc, name;},
		{ Slice => {} }
	);

	my @sizes;
	for my $table ( @{$tables} ) {
		my $rows = $table->{estimated_rows};
		if ( $opts{exact} ) {
			($rows) = $dbh->selectrow_array( 'select count(*) from ' . $table->{quoted_name} . ';' );
		}

		push(
			@sizes,
			{
				name        => $table->{name},
				rows        => ( defined $rows ? $rows + 0 : undef ),
				dead_rows   => $table->{dead_rows} + 0,
				table_bytes => $table->{table_bytes} + 0,
				index_bytes => $table->{index_bytes} + 0,
				total_bytes => $table->{total_bytes} + 0,
			}
		);
	} ## end for my $table ( @{$tables} )

	my ($database_bytes) = $dbh->selectrow_array('select pg_database_size( current_database() );');

	return {
		database_bytes => $database_bytes + 0,
		exact          => ( $opts{exact} ? 1 : 0 ),
		tables         => \@sizes,
	};
} ## end sub db_size

=head1 AUTHOR

Zane C. Bowers-Hadley, C<< <vvelox at vvelox.net> >>

=head1 BUGS

Please report any bugs or feature requests to C<bug-lilith at rt.cpan.org>, or through
the web interface at L<https://rt.cpan.org/NoAuth/ReportBug.html?Queue=Lilith>.  I will be notified, and then you'll
automatically be notified of progress on your bug as I make changes.




=head1 SUPPORT

You can find documentation for this module with the perldoc command.

    perldoc Lilith


You can also look for information at:

=over 4

=item * RT: CPAN's request tracker (report bugs here)

L<https://rt.cpan.org/NoAuth/Bugs.html?Dist=Lilith>

=item * CPAN Ratings

L<https://cpanratings.perl.org/d/Lilith>

=item * Search CPAN

L<https://metacpan.org/release/Lilith>

=back


=head1 LICENSE AND COPYRIGHT

This software is Copyright (c) 2022 by Zane C. Bowers-Hadley.

This is free software, licensed under:

  The Artistic License 2.0 (GPL Compatible)


=cut

1;    # End of Lilith
