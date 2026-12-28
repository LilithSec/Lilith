#!perl
use 5.006;
use strict;
use warnings;
use utf8;
use Test::More;
use Mojo::DOM  ();
use Mojo::Util qw( trim );
use lib 't/lib';
use TestWeb qw( make_app );

# The parts of the event page fetched after it loads: the CAPE results, the
# escalations, what it may be escalated to, and how escalating it went.

use_ok('Lilith::Web') or BAIL_OUT('Lilith::Web failed to load');

my $t = make_app("escalation_enable = true\n");
my $c = $t->app->build_controller;

# The DOM of one of them.
sub card {
	my ( $template, $info ) = @_;

	return Mojo::DOM->new( $c->render_to_string( "event/$template", layout => undef, id => 5, info => $info ) );
}

# The text of each cell of each row of the table in one.
sub rows {
	my ($dom) = @_;

	return $dom->find('tbody tr')->map(
		sub {
			$_->find('td')->map( sub { trim( $_->all_text ) } )->to_array;
		}
	)->to_array;
}

# ---------------------------------------------------------------------------
# 1.  CAPE results
# ---------------------------------------------------------------------------

{
	my $dom = card(
		'_cape_results',
		{
			shots            => [ 'shots/0001.jpg', 'shots/0002.jpg' ],
			report_available => 1,
			web_report_url   => 'https://cape.example.com/analysis/7/',
			lite             => {
				malscore   => 8.5,
				signatures => [
					{ severity => 1,     name => 'low',  description => '<b>first</b>' },
					{ severity => undef, name => 'none', description => 'unknown' },
					'not a signature',
					{ severity => 3, name => 'high', description => 'worst' },
				],
			},
		}
	);
	is( $dom->at('[data-status]')->attr('data-status'), '2 screenshots', 'screenshots are counted' );
	is( $dom->at('.badge.bg-danger')->text,             '8.5',           'a high malscore is red' );
	is_deeply(
		rows($dom),
		[ [ 3, 'high', 'worst' ], [ 1, 'low', '<b>first</b>' ], [ '', 'none', 'unknown' ] ],
		'signatures are most severe first and escaped'
	);
	is_deeply(
		$dom->find('a img')->map( attr => 'src' )->to_array,
		[ '/event/cape/5/cape_result/shots/0001.jpg', '/event/cape/5/cape_result/shots/0002.jpg' ],
		'screenshots come via Lilith'
	);
	ok( $dom->at('a[href="https://cape.example.com/analysis/7/"]'), 'the report in CAPE is linked to' );
}

{
	my $dom = card( '_cape_results', { shots => [], report_available => 0, lite => undef } );
	is( $dom->at('[data-status]')->attr('data-status'), '0 screenshots' );
	like( $dom->all_text, qr/No screenshots\./, 'no screenshots is said' );
	ok( !$dom->at('table, button, a, iframe, .badge'), 'nothing is shown for what there is not' );
}

foreach my $score ( [ 3.9, 'bg-secondary' ], [ '4.0', 'bg-warning' ], [ 10, 'bg-danger' ], [ 'n/a', 'bg-secondary' ] ) {
	my $dom = card( '_cape_results', { shots => ['shots/1.jpg'], lite => { malscore => $score->[0] } } );
	is( $dom->at( '.badge.' . $score->[1] )->text, $score->[0], "malscore $score->[0] is $score->[1]" );
	is( $dom->at('[data-status]')->attr('data-status'), '1 screenshot' );
}

# ---------------------------------------------------------------------------
# 2.  Escalations
# ---------------------------------------------------------------------------

{
	my @escalations = (
		{
			timestamp    => '2026-07-05',
			target_id    => 1,
			target_name  => 'soc-hook',
			status       => 'sent',
			requested_by => 'someone',
			note         => '<i>note</i>',
			raw          => '{"b":1,"a":"é<"}',
		},
		{ target_id => undef, target_name => 'gone', status => 'failed', error => 'timed out' },
		{ target_id => undef, target_name => undef,  status => 'pending' },
	);
	no warnings qw(redefine once);
	local *Lilith::escalations_for = sub { return \@escalations; };
	use warnings qw(redefine once);

	my $url = '/api/escalation/history/suricata/9?html=1';
	my $dom = $t->get_ok($url)->status_is(200)->content_type_like(qr{^text/html})->tx->res->dom;
	is( $dom->at('[data-status]')->attr('data-status'), '3 escalations', 'escalations are counted' );
	ok( !$dom->at('nav'), 'the rest of the page is not there' );

	my $rows = rows($dom);
	is_deeply( [ @{ $rows->[0] }[ 0 .. 5 ] ], [ '2026-07-05', 'soc-hook', 'sent', 'someone', '<i>note</i>', '' ] );
	is_deeply( $rows->[1], [ '', 'gone (deleted)',   'failed',  '', '', 'timed out', '' ], 'a deleted target' );
	is_deeply( $rows->[2], [ '', '(unknown target)', 'pending', '', '', '', '' ], 'one from before names were kept' );
	like( $dom->at('details pre')->text, qr/"a" : "é<",\s+"b" : 1/, 'raw is decoded and shown' );
	is_deeply(
		$dom->find('.badge')->map( attr => 'class' )->to_array,
		[ 'badge bg-success', 'badge bg-danger', 'badge bg-secondary' ],
		'each status has its color'
	);

	@escalations = ();
	$t->get_ok($url)->status_is(200)->content_like(qr/This event has not been escalated\./);
	is( $t->tx->res->dom->at('[data-status]')->attr('data-status'), '0 escalations' );

	$t->get_ok('/api/escalation/history/bad/9?html=1')->status_is(400)->json_is( '/error', 'invalid table' );
}

# ---------------------------------------------------------------------------
# 3.  How escalating went
# ---------------------------------------------------------------------------

{
	no warnings qw(redefine once);
	local *Lilith::escalate = sub {
		return [
			{ target_id => 1, target_name => 'soc-hook', status => 'sent' },
			{ target_id => 2, target_name => undef, status => 'failed', error => 'no <such> target' },
		];
	};
	use warnings qw(redefine once);

	my %body = ( table => 'suricata', id => 9, target_ids => [ 1, 2 ] );
	$t->post_ok( '/api/escalation/escalate?html=1' => json => \%body )
		->status_is(200)
		->content_type_like(qr{^text/html})
		->text_is( 'div:nth-of-type(1) .badge.bg-success', 'sent' )
		->text_is( 'div:nth-of-type(1) .ms-1',             'soc-hook' )
		->text_is( 'div:nth-of-type(2) .badge.bg-danger',  'failed' )
		->text_is( 'div:nth-of-type(2) .ms-1',             'target #2 — no <such> target' );

	$t->post_ok( '/api/escalation/escalate?html=1' => json => { %body, target_ids => [] } )
		->status_is(400)
		->json_has( '/error', 'errors are still JSON' );
}

# ---------------------------------------------------------------------------
# 4.  What it may be escalated to
# ---------------------------------------------------------------------------

{
	my @targets = (
		{
			id          => 1,
			name        => 'soc-hook',
			type        => 'Webhook',
			enabled     => 1,
			description => 'the <SOC>',
			config      => { apikey => 'sekritvalue' }
		},
		{ id => 2, name => 'turned-off', type => 'Webhook', enabled => 0, config => {} },
		{ id => 3, name => 'plain',      type => 'Email',   enabled => 1, config => {} },
	);
	no warnings qw(redefine once);
	local *Lilith::escalation_targets = sub { return \@targets; };
	use warnings qw(redefine once);

	my $dom
		= $t->get_ok('/api/escalation/targets?html=1')
		->status_is(200)
		->content_type_like(qr{^text/html})
		->content_unlike( qr/sekritvalue/, 'nothing secret is in it' )
		->tx->res->dom;
	is_deeply(
		$dom->find('input.esc-target-check[type="checkbox"]')->map( attr => 'value' )->to_array,
		[ 1, 3 ],
		'only the enabled ones may be picked'
	);
	is( $dom->at('label[for="esc-target-1"]')->text, 'soc-hook (Webhook) — the <SOC>', 'with a description' );
	is( $dom->at('label[for="esc-target-3"]')->text, 'plain (Email)',                  '... and with out one' );
	ok( !$dom->at('input[checked]'), 'none are picked to begin with' );

	@targets = ( $targets[1] );
	$t->get_ok('/api/escalation/targets?html=1')
		->status_is(200)
		->element_exists_not( 'input', 'none to pick when none are enabled' )
		->element_exists( 'a[href="/escalation"]', '... with a link to where to add one' );
	$t->get_ok('/api/escalation/targets')->json_is( '/targets/0/name', 'turned-off', 'the JSON has them all still' );
}

done_testing;

