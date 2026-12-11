#!/usr/bin/perl -w

package main;

use rrr::rrr_helper;
use rrr::rrr_helper::rrr_message;
use rrr::rrr_helper::rrr_settings;
use rrr::rrr_helper::rrr_debug;

use bytes;

my $debug = { };
bless $debug, rrr::rrr_helper::rrr_debug;

my $sent = 0;

sub source {
	my $message = shift;

	$message->{'topic'} = "AAAAAA-" . ($sent++ % 100);

	$message->send();

	return 1;
}

my $received = 0;

sub process {
	my $message = shift;

	$debug->msg(1, "Topic " . $message->{'topic'} . " $sent/" . $received++ . "\n");

	return 1;
}
