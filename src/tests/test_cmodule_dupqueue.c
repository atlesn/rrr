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
static const char data_a[] = "my-data-a";
static const char data_b[] = "my-data-b";

struct rrr_test_cmodule_spec {
	const char *datas[3];
	int data_pos;
};

static int __rrr_test_cmodule_read_callback (const void *data, size_t data_size, void *arg) {
	struct rrr_test_cmodule_spec *spec = arg;

	if (data_size != strlen(spec->datas[spec->data_pos])) {
		TEST_MSG("Data size mismatch\n");
		return 1;
	}

	if (memcmp(data, spec->datas[spec->data_pos], data_size) != 0) {
		TEST_MSG("Data mismatch\n");
		return 1;
	}

	spec->data_pos++;

	return 0;
}

int rrr_test_cmodule_dupqueue (void) {
	int ret = 0;

	struct rrr_cmodule_dupqueue *queue;
	struct rrr_test_cmodule_spec spec = {0};

	if ((ret = rrr_cmodule_dupqueue_new(&queue)) != 0) {
		goto out;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_a, strlen(topic_a), data_a, strlen(data_a))) != 0) {
		goto out_destroy;
	}

	spec.datas[0] = data_a;
	spec.data_pos = 0;

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&spec
	)) != 0) {
		goto out_destroy;
	}

	if (spec.data_pos != 1) {
		TEST_MSG("A: Callback count was not 1\n");
		ret = 1;
		goto out_destroy;
	}

	/* ===================================================== */

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_b, strlen(topic_b), data_b, strlen(data_b))) != 0) {
		goto out_destroy;
	}

	spec.datas[0] = data_b;
	spec.data_pos = 0;

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&spec
	)) != 0) {
		goto out_destroy;
	}

	if (spec.data_pos != 1) {
		TEST_MSG("B: Callback count was not 1\n");
		ret = 1;
		goto out_destroy;
	}

	/* ===================================================== */

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_b, strlen(topic_b), data_b, strlen(data_b))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_b, strlen(topic_b), data_b, strlen(data_b))) != 0) {
		goto out_destroy;
	}

	spec.datas[0] = data_b;
	spec.data_pos = 0;

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&spec
	)) != 0) {
		goto out_destroy;
	}

	if (spec.data_pos != 1) {
		TEST_MSG("C: Callback count was not 1\n");
		ret = 1;
		goto out_destroy;
	}

	/* ===================================================== */

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_a, strlen(topic_a), data_a, strlen(data_a))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_b, strlen(topic_b), data_b, strlen(data_b))) != 0) {
		goto out_destroy;
	}

	spec.datas[0] = data_a;
	spec.datas[1] = data_b;
	spec.data_pos = 0;

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&spec
	)) != 0) {
		goto out_destroy;
	}

	if (spec.data_pos != 2) {
		TEST_MSG("D: Callback count was not 2\n");
		ret = 1;
		goto out_destroy;
	}

	/* ===================================================== */

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_a, strlen(topic_a), data_a, strlen(data_a))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, NULL, 0, data_b, strlen(data_b))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, NULL, 0, data_b, strlen(data_b))) != 0) {
		goto out_destroy;
	}

	spec.datas[0] = data_a;
	spec.datas[1] = data_b;
	spec.datas[2] = data_b;
	spec.data_pos = 0;

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&spec
	)) != 0) {
		goto out_destroy;
	}

	if (spec.data_pos != 3) {
		TEST_MSG("E: Callback count was not 3\n");
		ret = 1;
		goto out_destroy;
	}

	/* ===================================================== */

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_a, strlen(topic_a), data_a, strlen(data_a))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_b, strlen(topic_b), data_b, strlen(data_b))) != 0) {
		goto out_destroy;
	}

	if ((ret = rrr_cmodule_dupqueue_put(queue, topic_a, strlen(topic_a), data_a, strlen(data_a))) != 0) {
		goto out_destroy;
	}

	spec.datas[0] = data_b;
	spec.datas[1] = data_a;
	spec.data_pos = 0;

	if ((ret = rrr_cmodule_dupqueue_read_and_clear (
		queue,
		__rrr_test_cmodule_read_callback,
		&spec
	)) != 0) {
		goto out_destroy;
	}

	if (spec.data_pos != 2) {
		TEST_MSG("F: Callback count was not 2\n");
		ret = 1;
		goto out_destroy;
	}

	out_destroy:
		rrr_cmodule_dupqueue_destroy(queue);
	out:
		return ret;
}

