#!perl
use 5.010;
use strict;
use warnings;
use Test::More;
use File::Slurp qw( append_file read_file write_file );
use File::Temp  qw( tempdir );
use JSON        qw( decode_json encode_json );
use POSIX       ();
use Time::HiRes qw( sleep );

use Lilith ();

# Lilith->run carrying on from where the last run got to. Each run is a child
# that gets killed, with the database and syslog replaced by files.
my $dir            = tempdir( CLEANUP => 1 );
my $eve            = $dir . '/eve.json';
my $positions_file = $dir . '/positions.json';
my $stored_file    = $dir . '/stored';
my $logged_file    = $dir . '/logged';
my $db_down        = $dir . '/db_down';

my $child;

# Appends to the EVE file, a alert for each number and something that is not one
# for each undef.
sub add_to_eve {
	my (@sids) = @_;
	foreach my $sid (@sids) {
		my %record = (
			timestamp  => '2026-01-02T03:04:05.000000+0000',
			event_type => defined($sid) ? 'alert' : 'flow',
			flow_id    => 1,
		);
		if ( defined($sid) ) {
			$record{alert} = { signature_id => $sid, signature => 'test', gid => 1, rev => 1 };
		}
		append_file( $eve, encode_json( \%record ) . "\n" );
	} ## end foreach my $sid (@sids)
	return;
} ## end sub add_to_eve

# Starts Lilith->run in a child.
sub start_run {
	my ($save_to) = @_;
	$child = fork() // die( 'fork failed... ' . $! );
	if ($child) {
		return;
	}
	no warnings 'redefine';
	local $SIG{__WARN__}        = sub { };
	local *Log::Drek::log_drek  = sub { append_file( $logged_file, $_[1] . "\n" ); return; };
	local *Lilith::insert_alert = sub {
		my ( $self, %opts ) = @_;
		if ( -e $db_down ) {
			die( 'database is down' . "\n" );
		}
		if ( $opts{row}{sid} == 666 ) {
			die( 'refused' . "\n" );
		}
		append_file( $stored_file, $opts{row}{sid} . "\n" );
		return 1;
	};
	local *Lilith::_escalation_dbh = sub {
		if ( -e $db_down ) {
			die( 'database is down' . "\n" );
		}
		return 1;
	};
	eval {
		Lilith->new( dsn => 'dbi:NoSuchDriver:' )->run(
			files          => { foo => { instance => 'foo-pie', type => 'suricata', eve => $eve } },
			positions_file => $save_to,
		);
	};
	# not exit, as that would run the END blocks of the test
	POSIX::_exit(1);
} ## end sub start_run

sub stop_run {
	my ($signal) = @_;
	kill( $signal, $child );
	waitpid( $child, 0 );
	$child = undef;
	return;
}

# Waits up to 20 seconds for something to be true, returning if it came to be.
sub wait_for {
	my ($is_true) = @_;
	foreach ( 1 .. 200 ) {
		if ( $is_true->() ) {
			return 1;
		}
		sleep(0.1);
	}
	return 0;
} ## end sub wait_for

sub stored { return -e $stored_file ? join( ' ', split( /\n/, scalar( read_file($stored_file) ) ) ) : ''; }
sub logged { return -e $logged_file ? scalar( read_file($logged_file) )                             : ''; }

sub wait_for_stored {
	my ( $expected, $name ) = @_;
	wait_for( sub { return length( stored() ) >= length($expected); } );
	is( stored(), $expected, $name );
	return;
}

# Clears out everything and starts the first run on a EVE file with a old alert.
sub first_run {
	unlink( $eve, $eve . '.0', $positions_file, $stored_file, $logged_file, $db_down );
	add_to_eve(100);
	start_run($positions_file);
	ok( wait_for( sub { return -e $positions_file; } ), 'positions saved at the start' );
	return;
}

END {
	if ($child) {
		stop_run('KILL');
	}
}

foreach my $signal ( 'TERM', 'KILL' ) {
	subtest 'restarted by ' . $signal => sub {
		first_run();
		add_to_eve( 1, undef );
		wait_for_stored( '1', 'old alert not stored, new one is' );
		# the save comes after what was stored is written
		ok( wait_for( sub { return saved_offset() > 0 && saved_offset() == length_through_alert(2); } ), 'saved' );
		stop_run($signal);
		add_to_eve( 2, undef );
		start_run($positions_file);
		add_to_eve(3);
		wait_for_stored( '1 2 3', 'each stored the once' );
		stop_run($signal);
	}; ## end sub
} ## end foreach my $signal ( 'TERM', 'KILL' )

# Where the saved position is.
sub saved_offset {
	my $saved = decode_json( scalar( read_file($positions_file) ) );
	return $saved->{foo}{$eve}{offset};
}

# How long the EVE file is through the given line.
sub length_through_alert {
	my ($line) = @_;
	my @lines = read_file($eve);
	return length( join( '', @lines[ 0 .. $line - 1 ] ) );
}

subtest 'rotated' => sub {
	first_run();
	add_to_eve(1);
	wait_for_stored( '1', 'stored from the old file' );
	rename( $eve, $eve . '.0' );
	add_to_eve( undef, 2 );
	wait_for_stored( '1 2', 'stored from the new file' );
	ok( wait_for( sub { return saved_offset() == length_through_alert(2); } ), 'saved' );
	stop_run('KILL');
	rename( $eve, $eve . '.0' );
	add_to_eve(3);
	start_run($positions_file);
	wait_for_stored( '1 2 3', 'rotated while down' );
	stop_run('KILL');
}; ## end 'rotated' => sub

subtest 'failed insert' => sub {
	first_run();
	write_file( $db_down, '' );
	add_to_eve(1);
	ok( wait_for( sub { return logged() =~ /SQL INSERT issue/; } ), 'failure logged' );
	stop_run('TERM');
	unlink($db_down);
	start_run($positions_file);
	wait_for_stored( '1', 'stored by the next run' );
	stop_run('TERM');
}; ## end 'failed insert' => sub

subtest 'database gone for a while' => sub {
	first_run();
	write_file( $db_down, '' );
	add_to_eve( 1, 2 );
	ok( wait_for( sub { return logged() =~ /waiting for it/; } ), 'waiting logged' );
	add_to_eve(3);
	unlink($db_down);
	wait_for_stored( '1 2 3', 'all stored by the same run once it is back' );
	ok( wait_for( sub { return logged() =~ /reachable again/; } ), 'its return logged' );
	my @waits = logged() =~ /waiting for it/g;
	is( scalar(@waits), 1, 'waiting logged the once' );
	stop_run('TERM');
}; ## end 'database gone for a while' => sub

subtest 'refused alert' => sub {
	first_run();
	add_to_eve( 1, 666, 2 );
	wait_for_stored( '1 2', 'skipped and the next stored' );
	my @refusals = logged() =~ /SQL INSERT issue.*refused/g;
	is( scalar(@refusals), 1, 'logged the once' );
	stop_run('TERM');
}; ## end 'refused alert' => sub

subtest 'unusable positions file' => sub {
	foreach my $contents ( '{ not json', '[]', '{"foo":[]}' ) {
		unlink( $eve, $stored_file, $logged_file );
		add_to_eve(100);
		write_file( $positions_file, $contents );
		start_run($positions_file);
		ok( wait_for( sub { return read_file($positions_file) =~ /offset/; } ), 'replaced... ' . $contents );
		like( logged(), qr/Failed to read the positions file/, '... and logged' );
		add_to_eve(1);
		wait_for_stored( '1', '... and followed from the end' );
		stop_run('KILL');
	} ## end foreach my $contents ( '{ not json', '[]', '{"foo":[]}'})
}; ## end 'unusable positions file' => sub

subtest 'positions file that can not be written' => sub {
	unlink( $eve, $stored_file, $logged_file );
	add_to_eve(100);
	start_run( $dir . '/nonexistent/positions.json' );
	ok( wait_for( sub { return logged() =~ /Failed to write the positions file/; } ), 'logged' );
	add_to_eve( 1, 2 );
	wait_for_stored( '1 2', 'still followed' );
	add_to_eve(3);
	wait_for_stored( '1 2 3', '... and carries on' );
	my @failures = logged() =~ /Failed to write/g;
	is( scalar(@failures), 1, 'only logged the once' );
	stop_run('KILL');
}; ## end 'positions file that can not be written' => sub

subtest 'no positions file' => sub {
	unlink( $eve, $stored_file, $logged_file );
	add_to_eve(100);
	start_run(undef);
	# nothing says when it has started following, so add till one is stored
	ok( wait_for( sub { add_to_eve(1); return stored() ne ''; } ), 'followed' );
	unlike( stored(), qr/100/,       'from the end' );
	unlike( logged(), qr/positions/, 'nothing logged about it' );
	stop_run('KILL');
}; ## end 'no positions file' => sub

done_testing;
