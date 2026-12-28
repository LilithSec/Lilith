#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use lib 't/lib';

use Lilith                 ();
use Lilith::DBUtil         qw( parse_db_timestamp );
use Lilith::Schema         ();
use DBIx::Class::Migration ();
use File::Temp             qw( tempdir );
use Mojo::File             qw( path );
use Mojo::URL              ();
use POSIX                  ();
use Test::Mojo             ();

# Timestamps as PostgreSQL gives them in different time zones, and what is made
# from them for a event: the window to get the PCAP of it for and the time that
# the links to the logs are for.
use TestPG ();

plan skip_all => 'PostgreSQL server binaries (initdb/pg_ctl/postgres) not found'
	unless TestPG->bindir;

my $pg = eval { TestPG->new };
BAIL_OUT("could not start PostgreSQL: $@") unless $pg;

DBIx::Class::Migration->new(
	schema_class => 'Lilith::Schema',
	schema_args  => [ $pg->dsn, $pg->user, $pg->pass ],
)->dbic_dh->install;

my $dbh = $pg->dbh;

# each with what its offset looks like in January
my %offset_of = (
	'UTC'              => '+00',
	'America/Chicago'  => '-06',
	'Asia/Tokyo'       => '+09',
	'Asia/Kolkata'     => '+05:30',
	'Asia/Kathmandu'   => '+05:45',
	'America/St_Johns' => '-03:30',
);

subtest 'parse_db_timestamp' => sub {
	for my $zone ( sort keys %offset_of ) {
		$dbh->do( 'set timezone to ' . $dbh->quote($zone) . ';' );
		for my $time ( '2026-01-02 03:04:05.123456+00', '2026-01-02 03:04:05+00' ) {
			my ( $as_text, $epoch )
				= $dbh->selectrow_array( 'select ?::timestamptz::text, extract( epoch from ?::timestamptz )::bigint;',
					undef, $time, $time );
			like( $as_text, qr/\Q$offset_of{$zone}\E$/, $zone . ' is written as ' . $as_text );
			is( parse_db_timestamp($as_text)->epoch, $epoch, '... and read right' );
		}
	} ## end for my $zone ( sort keys %offset_of )
	is( parse_db_timestamp(undef),  undef, 'undef' );
	is( parse_db_timestamp('nope'), undef, 'not a timestamp' );
}; ## end 'parse_db_timestamp' => sub

# Every form of a start or end time that PostgreSQL takes as well has to come to
# what PostgreSQL makes of it.
subtest 'the start and end of a search' => sub {
	for my $zone ( sort keys %offset_of ) {
		$dbh->do( 'set timezone to ' . $dbh->quote($zone) . ';' );
		my $epoch_of = sub {
			return ( $dbh->selectrow_array( 'select extract( epoch from ?::timestamptz )::bigint;', undef, $_[0] ) )[0];
		};
		for my $clock ( '2026-01-02 03:04', '2026-01-02T03:04:05', '2026-01-02 03:04:05', '2026-07-02 03:04:05.123' ) {
			for my $offset ( '', qw( Z +00 +0000 -06 -0600 -06:00 +05:30 +0530 -03:30 ), ' +00', ' -06:00', ' +0530' ) {
				my $time = $clock . $offset;
				( my $whole_seconds = $time ) =~ s/\.[0-9]+//;
				is( $epoch_of->( Lilith::_parse_search_time( 'start', $time ) ),
					$epoch_of->($whole_seconds), $time . ' in ' . $zone );
			}
		}
		is( $epoch_of->( Lilith::_parse_search_time( 'start', '1767323045' ) ), 1767323045, 'seconds since the epoch in ' . $zone );
		for my $box_zone ( 'UTC', 'Asia/Kolkata' ) {
			local $ENV{TZ} = $box_zone;
			POSIX::tzset();
			my $off_by = abs( $epoch_of->( Lilith::_parse_search_time( 'start', 'now-1h' ) ) - ( time - 3600 ) );
			cmp_ok( $off_by, '<=', 2, 'now-1h from ' . $box_zone . ' in ' . $zone );
		}
		POSIX::tzset();
	}
};

$dbh->do( q{insert into suricata_alerts}
		. q{ ( instance, host, timestamp, flow_start, event_id, src_ip, dest_ip, raw ) values}
		. q{ ( 'foo-pie', 'sensor1', '2026-01-02 03:04:05+00', '2026-01-02 03:00:00+00', 'e', '192.0.2.1', '192.0.2.2', '{}' );}
);
my ( $flow_start, $timestamp ) = $dbh->selectrow_array(
	q{select extract( epoch from flow_start )::bigint, extract( epoch from timestamp )::bigint from suricata_alerts;});

# a virani that notes what it was asked for
my $dir = tempdir( CLEANUP => 1 );
path( $dir . '/virani' )->spew( "#!/bin/sh\necho \"\$*\" > " . $dir . "/asked\n" )->chmod(0755);
path( $dir . '/lilith.toml' )->spew( 'dsn = "'
		. $pg->dsn
		. qq{"\nuser = "postgres"\npass = ""\n[virani.foo-pie]\nurl = "http://127.0.0.1:1/"\n[allani]\ndsn = "dbi:Pg:dbname=none"\n} );
$ENV{LILITH_CONFIG}  = $dir . '/lilith.toml';
$ENV{MOJO_LOG_LEVEL} = 'fatal';

for my $zone ( sort keys %offset_of ) {
	subtest 'a event, with PostgreSQL in ' . $zone => sub {

		# what libpq has the session use, so every connection made is in it
		local $ENV{PGTZ} = $zone;

		my $web = Test::Mojo->new('Lilith::Web');

		# the connection is shared, so the one for the last zone has to go
		$web->app->lilith->_escalation_dbh->disconnect;
		$web->get_ok('/event/suricata/1')->status_is(200);
		my $page = $web->tx->res->dom;
		like( $page->to_string, qr/\Q$offset_of{$zone}\E/, 'the time on the page is in it' );
		my ( $start, $end ) = ( $flow_start - 60, $timestamp + 60 );
		my $pcap = $page->at('#pcap-controls');
		ok( $pcap, 'the PCAP is offered' );
		is_deeply(
			[ $pcap ? @{$pcap}{qw( data-start data-end )} : () ],
			[ $start, $end ],
			'... for the right window'
		);

		my $link   = $page->at('a.dropdown-item[href*="source=syslog"]');
		my $around = $link ? Mojo::URL->new( $link->{href} )->query->param('around') : undef;
		is( $around && $dbh->selectrow_array( 'select extract( epoch from ?::timestamptz )::bigint;', undef, $around ),
			$timestamp, 'the links to the logs are for the time of it' );

		# a search for the minute it was in, given in a zone of neither
		my $lilith = Lilith->new( dsn => $pg->dsn, user => $pg->user, pass => $pg->pass );
		my $found  = sub { return scalar( @{ $lilith->search( table => 'suricata', start => $_[0], end => $_[1] ) } ); };
		is( $found->( '2026-01-02 08:04:00+05:00', '2026-01-02 08:05:00+05:00' ), 1, 'found by a search for when it was' );
		is( $found->( '2026-01-02 03:04:00+05:00', '2026-01-02 03:05:00+05:00' ), 0, 'and not by one for another time' );

		local $ENV{PATH} = $dir . ':' . $ENV{PATH};
		unlink( $dir . '/asked' );
		my $printed = readpipe( join( ' ',
			$^X, '-Ilib', 'src_bin/lilith', '--config', $dir . '/lilith.toml',
			'event', '--id', '1', '--pcap', $dir . '/out.pcap', '2>&1' ) );
		ok( -e $dir . '/asked', 'lilith event --pcap gets as far as asking for it' ) or diag($printed);
		like( ( -e $dir . '/asked' ? path( $dir . '/asked' )->slurp : '' ), qr/-s $start -e $end /, '... for the right window' );

		# the time in a table of search results, with and with out its offset
		my ($local_time) = $dbh->selectrow_array( q{select to_char( timestamp at time zone ?, 'YYYY-MM-DD HH24:MI:SS' ) from suricata_alerts;},
			undef, $zone );
		for my $drop ( 0, 1 ) {
			local $ENV{Lilith_timestamp_drop_offset} = $drop;
			my $table = readpipe( join( ' ',
				$^X, '-Ilib', 'src_bin/lilith', '--config', $dir . '/lilith.toml',
				'search', '-m', '5256000', '--columns', 'timestamp' ) );
			my $expected = $local_time . ( $drop ? '' : $offset_of{$zone} );
			like( $table, qr/^\s*\Q$expected\E\s*$/m, 'Lilith_timestamp_drop_offset=' . $drop . ' shows ' . $expected );
		}
	}; ## end sub
} ## end for my $zone ( sort keys %offset_of )

$dbh->disconnect;
$pg->stop;

done_testing();
