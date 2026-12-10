/*

Read Route Record

Copyright (C) 2026 Atle Solbakken atle@goliathdns.no

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

#include <string.h>

#include "../lib/log.h"
#include "../lib/allocator.h"

#include "test_cmodule_dupqueue.h"
#include "test.h"

#include "../lib/cmodule/cmodule_dupqueue.h"

static const char topic_a[] = "my-topic-a";
static const char topic_b[] = "my-topic-b";
static const char data_template[] = "datadatadatadata";
static int arg_template = 0xdeadbeef;

static volatile int callback_count = 0;

static int __rrr_test_cmodule_read_callback (const void *data, size_t data_size, void *arg) {
	if (*(int*)arg != arg_template || arg != &arg_template) {
		TEST_MSG("Invalid argument\n");
		return 1;
	}

	if (data_size != strlen(data_template)) {
		TEST_MSG("Data size mismatch\n");
		return 1;
	}

	if (memcmp(data, data_template, data_size) != 0) {
		TEST_MSG("Data mismatch\n");
		return 1;
	}

	callback_count++;

	return 0;
}

int rrr_test_cmodule_dupqueue (void) {
	int ret = 0;

	struct rrr_cmodule_dupqueue *queue;

	if ((ret = rrr_cmodule_dupqueue_new(&queue)) != 0) {
		goto out;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_a, strlen(topic_a), data_template, strlen(data_template))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&arg_template
	)) != 0) {
		goto out_destroy;
	}

	if (callback_count != 1) {
		TEST_MSG("Callback count was not 1\n");
		ret = 1;
		goto out_destroy;
	}

	/* ===================================================== */

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_b, strlen(topic_b), data_template, strlen(data_template))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&arg_template
	)) != 0) {
		goto out_destroy;
	}

	if (callback_count != 2) {
		TEST_MSG("Callback count was not 2\n");
		ret = 1;
		goto out_destroy;
	}

	/* ===================================================== */

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_b, strlen(topic_b), data_template, strlen(data_template))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_b, strlen(topic_b), data_template, strlen(data_template))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&arg_template
	)) != 0) {
		goto out_destroy;
	}

	if (callback_count != 3) {
		TEST_MSG("Callback count was not 3\n");
		ret = 1;
		goto out_destroy;
	}

	/* ===================================================== */

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_a, strlen(topic_a), data_template, strlen(data_template))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_b, strlen(topic_b), data_template, strlen(data_template))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&arg_template
	)) != 0) {
		goto out_destroy;
	}

	if (callback_count != 5) {
		TEST_MSG("Callback count was not 5\n");
		ret = 1;
		goto out_destroy;
	}

	/* ===================================================== */

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_a, strlen(topic_a), data_template, strlen(data_template))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, NULL, 0, data_template, strlen(data_template))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, NULL, 0, data_template, strlen(data_template))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&arg_template
	)) != 0) {
		goto out_destroy;
	}

	if (callback_count != 8) {
		TEST_MSG("Callback count was not 8\n");
		ret = 1;
		goto out_destroy;
	}

	out_destroy:
		rrr_cmodule_dupqueue_destroy(queue);
	out:
		return ret;
}

