#!perl
use 5.006;
use strict;
use warnings;
use Test::More;
use JSON qw( encode_json );
use lib 't/lib';
use TestWeb qw( make_app );

# The event view's protocol card, which shows what ever the EVE has for it.

use_ok('Lilith::Web') or BAIL_OUT('Lilith::Web failed to load');

my $t = make_app();

# The card for an event as { field => [ values ] }, and the page's DOM.
sub card {
	my ( $app_proto, $eve ) = @_;

	no warnings qw( redefine once );
	local *Lilith::search = sub { return [ { id => 1, app_proto => $app_proto, raw => encode_json($eve) } ]; };
	use warnings qw( redefine once );
	$t->get_ok('/event/suricata/1')->status_is( 200, $app_proto . ' event renders' );

	my $dom = $t->tx->res->dom;
	my %fields;
	foreach my $row ( $dom->find('.event-proto-table tr')->each ) {
		$fields{ $row->at('th')->text } = $row->find('td > div')->map(
			sub {
				( my $value = $_->text ) =~ s/^\s+|\s+$//g;
				return $value;
			}
		)->to_array;
	}
	return ( \%fields, $dom );
} ## end sub card

# The domains there are lookup buttons for.
sub domains { return $_[0]->find('.event-proto-table .domain-info-btn')->map( attr => 'data-domain' )->to_array; }

{
	my ( $fields, $dom ) = card(
		'tls',
		{
			tls  => { version  => 'TLS 1.2', sni => 'a.example', ja3 => { hash => 'abc' }, something_new => '<x>' },
			http => { hostname => 'not.it' }
		}
	);
	is_deeply(
		$fields,
		{ version => ['TLS 1.2'], sni => ['a.example'], 'ja3.hash' => ['abc'], something_new => ['<x>'] },
		'every field of the protocol is shown, and only of it'
	);
	is_deeply(
		$dom->find('.event-proto-table th')->map('text')->to_array,
		[ 'ja3.hash', 'sni', 'something_new', 'version' ],
		'by name'
	);
	is_deeply( domains($dom), ['a.example'], 'the SNI can be looked up' );
}

{
	my ( $fields, $dom ) = card(
		'dns',
		{
			dns => {
				queries => [ { rrname => 'q.example', rrtype => 'A' } ],
				answers => [ { rrname => 'q.example', ttl    => 5 }, { rrname => 'r.example', ttl => 6 } ],
				rd      => JSON::true(),
				aa      => JSON::false(),
				grouped => { A => [ '192.0.2.1', '192.0.2.2' ] },
				empty   => [],
				nothing => undef,
			}
		}
	);
	is_deeply(
		$fields,
		{
			queries     => ['rrname=q.example rrtype=A'],
			answers     => [ 'rrname=q.example ttl=5', 'rrname=r.example ttl=6' ],
			rd          => [1],
			aa          => [0],
			'grouped.A' => [ '192.0.2.1', '192.0.2.2' ],
		},
		'lists have a line for each, booleans are shown, and blanks are not'
	);
	is_deeply( domains($dom), ['q.example'], 'what was queried can be looked up' );
}

{
	my ( $fields, $dom ) = card(
		'smtp',
		{
			smtp  => { mail_from => '<a@from.example>', rcpt_to => [ '<b@to.example>', 'c@to2.example' ] },
			email => { subject   => 'hello' }
		}
	);
	is_deeply( $fields->{'email.subject'}, ['hello'], 'SMTP has what is in email as well' );
	is_deeply(
		domains($dom),
		[ 'from.example', 'to.example', 'to2.example' ],
		'the domains of addresses can be looked up'
	);

	($fields) = card( 'ftp', { ftp => { command => 'RETR' }, ftp_data => { filename => 'a.txt' } } );
	is_deeply( $fields, { command => ['RETR'], 'ftp_data.filename' => ['a.txt'] }, 'and FTP what is in ftp_data' );

	($fields) = card( 'bittorrent-dht', { bittorrent_dht => { transaction_id => 'abc' } } );
	is_deeply( $fields, { transaction_id => ['abc'] }, 'a - in the name of the protocol is a _ in the EVE' );
}

{
	my ( $fields, $dom ) = card(
		'http',
		{
			http => {
				hostname                     => 'web.example',
				http_request_body            => 'AAAA',
				http_response_body           => 'BBBB',
				http_response_body_printable => 'CCCC'
			}
		}
	);
	is_deeply( $fields, { hostname => ['web.example'] }, 'HTTP bodies are not among the fields' );
	is_deeply(
		$dom->find('.http-body-dl')->map( attr => 'data-body' )->to_array,
		[ 'AAAA', 'BBBB' ],
		'but have download buttons'
	);
}

{
	my ( $fields, $dom ) = card( 'failed', { alert => {} } );
	ok( !$dom->at('.event-proto-table'), 'there is no card without anything for the protocol' );
}

done_testing;
