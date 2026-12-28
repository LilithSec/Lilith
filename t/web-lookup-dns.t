#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use IO::Socket::INET ();
use Net::DNS         ();
use lib 't/lib';
use TestWeb qw( make_app );

# The DNS half of the lookups, against a name server of our own.

use_ok('Lilith::Web::Controller::Api') or BAIL_OUT('Lilith::Web::Controller::Api failed to load');

my @zone = (
	'example.com. A 192.0.2.1',
	'example.com. A 192.0.2.2',
	'example.com. AAAA 2001:db8::1',
	'example.com. NS ns1.example.com.',
	'example.com. MX 20 mx2.example.com.',
	'example.com. MX 10 mx1.example.com.',
	'example.com. TXT "something else"',
	'example.com. TXT "v=spf1 mx " "-all"',
	'example.com. SOA ns1.example.com. hostmaster.example.com. 1 2 3 4 5',
	'example.com. CAA 0 issue "ca.example.net"',
	'example.com. SRV 1 2 53 srv.example.com.',
	'www.example.com. CNAME example.com.',
	'_dmarc.example.com. TXT "v=DMARC1; p=reject"',
	'1.2.0.192.in-addr.arpa. PTR a.example.com.',
	'1.2.0.192.in-addr.arpa. PTR b.example.com.',
);

my $socket = IO::Socket::INET->new( Proto => 'udp', LocalAddr => '127.0.0.1' ) or die($!);
my $child  = fork();
die($!) unless defined($child);
if ( !$child ) {
	my @records = map { Net::DNS::RR->new($_) } @zone;
	while ( $socket->recv( my $data, 4096 ) ) {
		my $query = Net::DNS::Packet->new( \$data );
		my ($question) = $query->question;

		# one that never answers
		next if $question->qname eq 'slow.example.com' && $question->qtype eq 'CAA';

		my $reply = $query->reply;
		my @found = grep { $_->name eq $question->qname } @records;
		$reply->push( answer => grep { $_->type eq $question->qtype || $_->type eq 'CNAME' } @found );
		$reply->header->rcode( @found ? 'NOERROR' : 'NXDOMAIN' );
		$socket->send( $reply->data );
	} ## end while ( $socket->recv( my $data, 4096 ) )
	require POSIX;
	POSIX::_exit(0);
} ## end if ( !$child )
END { local $?; kill( 'KILL', $child ) if $child; }

# what new resolvers start with, once made so by there having been one
Net::DNS::Resolver->new;
Net::DNS::Resolver->nameservers('127.0.0.1');
Net::DNS::Resolver->port( $socket->sockport );

# whois is not what is being tested
no warnings qw( redefine once );
local *Lilith::Web::Controller::Api::_start_command = sub {
	my ( $timeout, @cmd ) = @_;
	return sub { return "@cmd"; };
};
use warnings qw( redefine once );

my $t          = make_app("dns_bg_timeout = 1\ndnstracer_enable = true\ndnstracer_flags = [\"-4\"]\n");
my $controller = Lilith::Web::Controller::Api->new( app => $t->app );

# ---------------------------------------------------------------------------
# 1.  Domain info
# ---------------------------------------------------------------------------

my $info = $controller->_domaininfo_gather('example.com');
is_deeply( [ sort @{ delete $info->{dns}{A} } ], [ '192.0.2.1', '192.0.2.2' ], 'every A record' );
is_deeply(
	[ sort @{ delete $info->{dns}{MX} } ],
	[ '10 mx1.example.com', '20 mx2.example.com' ],
	'MX records have the preference'
);
is_deeply( [ sort @{ delete $info->{dns}{TXT} } ], [ 'something else', 'v=spf1 mx -all' ], 'split TXT is joined' );
is_deeply(
	$info,
	{
		domain       => 'example.com',
		whois_domain => 'example.com',
		dns          => {
			AAAA => ['2001:db8:0:0:0:0:0:1'],
			NS   => ['ns1.example.com'],
			SOA  => ['ns1.example.com hostmaster@example.com serial=1 refresh=2 retry=3 expire=4 min=5'],
			CAA  => ['0 issue ca.example.net'],
			SRV  => ['1 2 53 srv.example.com'],
		},
		dns_error       => '',
		whois           => 'whois example.com',
		dnstracer       => 'dnstracer -4 example.com',
		dnstracer_error => '',
		cached          => 0,
	},
	'the rest of it'
);

is_deeply(
	$controller->_domaininfo_gather('www.example.com')->{dns},
	{ CNAME => ['example.com'] },
	'a record is only shown as the type it is'
);

my $began = time;
is_deeply( $controller->_domaininfo_gather('slow.example.com')->{dns}, {}, 'one query not being answered is fine' );
ok( time - $began < 5, '... and is given up on' );

# ---------------------------------------------------------------------------
# 2.  IP info
# ---------------------------------------------------------------------------

$info = $controller->_ipinfo_gather('192.0.2.1');
is( $info->{ptr_name}, '1.2.0.192.in-addr.arpa', 'the name asked about' );
is_deeply( [ sort split( /, /, $info->{rdns} ) ], [ 'a.example.com', 'b.example.com' ], 'every PTR record' );
is( $info->{rdns_error}, '', '... with no error' );

$info = $controller->_ipinfo_gather('192.0.2.9');
is( $info->{rdns},       '',         'no PTR record' );
is( $info->{rdns_error}, 'NXDOMAIN', '... says why' );

# ---------------------------------------------------------------------------
# 3.  Mail info
# ---------------------------------------------------------------------------

is_deeply(
	Lilith::Web::Controller::Api::_mx_gather('example.com'),
	[ { preference => 10, exchange => 'mx1.example.com' }, { preference => 20, exchange => 'mx2.example.com' } ],
	'MX records are in order of preference'
);
is_deeply( Lilith::Web::Controller::Api::_mx_gather('nothing.example.com'), [], '... and there may be none' );

my $spf = Lilith::Web::Controller::Api::_spfinfo_gather('example.com');
is( $spf->{record},       'v=spf1 mx -all', 'the SPF record is the one that is used' );
is( $spf->{summary}{all}, 'fail',           '... and is summarized' );
is_deeply(
	Lilith::Web::Controller::Api::_spfinfo_gather('nothing.example.com'),
	{ domain => 'nothing.example.com' },
	'there is neither with out one'
);

my $dmarc = Lilith::Web::Controller::Api::_dmarc_gather('mail.example.com');
is( $dmarc->{found_at}, 'example.com', 'the DMARC record of the domain a name is under is used' );
is( $dmarc->{p},        'reject',      '... and is parsed' );

done_testing;
