/*

Read Route Record

Copyright (C) 2026 Atle Solbakken atle@goliathdns.no

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

#include <assert.h>
#include <stdint.h>
#include <unistd.h>

#include "../log.h"
#include "../allocator.h"

struct rrr_cmodule_dupqueue_entry {
	void *data;
	size_t data_size;
	size_t topic_len;
};

struct rrr_cmodule_dupqueue {
	char *topics;
	size_t topics_len;
	size_t topics_pos;
	struct rrr_cmodule_dupqueue_entry *entries;
	size_t entries_size;
	size_t entries_pos;
	size_t dup_count;
};

int rrr_cmodule_dupqueue_new (struct rrr_cmodule_dupqueue **res) {
	struct rrr_cmodule_dupqueue *queue;

	if ((queue = rrr_allocate_zero(sizeof(*queue))) == NULL) {
		RRR_MSG_0("Failed to allocate memory in %s\n", __func__);
		return 1;
	}

	*res = queue;

	return 0;
}

void rrr_cmodule_dupqueue_destroy (struct rrr_cmodule_dupqueue *queue) {
	for (size_t i = 0; i < queue->entries_pos; i++) {
		RRR_FREE_IF_NOT_NULL(queue->entries[i].data);
	}
	rrr_free(queue->topics);
	rrr_free(queue->entries);
	rrr_free(queue);
}

int rrr_cmodule_dupqueue_put (
		struct rrr_cmodule_dupqueue *queue,
		const char *topic,
		size_t topic_len,
		const void *data,
		size_t data_size
) {
	if (topic_len > 0) {
		struct rrr_cmodule_dupqueue_entry *entry = queue->entries;
		size_t topics_pos = 0;
		while (topics_pos < queue->topics_pos) {
			if (topic_len == entry->topic_len && memcmp(queue->topics + topics_pos, topic, topic_len) == 0) {
				memset(queue->topics + topics_pos, '\0', topic_len);

				rrr_free(entry->data);
				entry->data = NULL;
				entry->data_size = 0;

				queue->dup_count++;

				break;
			}

			topics_pos += entry->topic_len;
			entry++;
		}
	}

	if (queue->entries_pos == queue->entries_size) {
		struct rrr_cmodule_dupqueue_entry *entries_new;
		size_t entries_size_new = queue->entries_size + 100;

		assert(entries_size_new > queue->entries_size);

		if ((entries_new = rrr_reallocate(queue->entries, sizeof(*queue->entries) * entries_size_new)) == NULL) {
			RRR_MSG_0("Failed to allocate entries in %s\n", __func__);
			return 1;
		}

		queue->entries = entries_new;
		queue->entries_size = entries_size_new;
	}

	if (topic_len > 0) {
		size_t topics_pos_new = queue->topics_pos + topic_len;
		assert (topics_pos_new > queue->topics_pos);

		if (topics_pos_new > queue->topics_len) {
			char *topics_new;

			size_t topics_len_new = queue->topics_len + topic_len;
			assert(topics_len_new > queue->topics_len);

			if ((topics_new = rrr_reallocate(queue->topics, topics_len_new)) == NULL) {
				RRR_MSG_0("Failed to allocate topics %s\n", __func__);
				return 1;
			}

			queue->topics = topics_new;
			queue->topics_len = topics_len_new;
		}
		memcpy(queue->topics + queue->topics_pos, topic, topic_len);
	}

	struct rrr_cmodule_dupqueue_entry entry = {0};

	if ((entry.data = rrr_allocate(data_size)) == NULL) {
		RRR_MSG_0("Failed to allocate data in %s\n", __func__);
		return 1;
	}

	memcpy(entry.data, data, data_size);
	entry.data_size = data_size;
	entry.topic_len = topic_len;

	queue->topics_pos += topic_len;
	queue->entries[queue->entries_pos++] = entry;

	return 0;
}

int rrr_cmodule_dupqueue_read_and_clear (
		struct rrr_cmodule_dupqueue *queue,
		int (*callback)(const void *data, size_t data_size, void *arg),
		void *callback_arg
) {
	int ret = 0;

	for (size_t i = 0; i < queue->entries_pos; i++) {
		struct rrr_cmodule_dupqueue_entry *entry = &queue->entries[i];

		if (entry->data == NULL)
			continue;

		if ((ret = callback(entry->data, entry->data_size, callback_arg)) != 0) {
			goto out;
		}
	}

	out:
	for (size_t i = 0; i < queue->entries_pos; i++) {
		RRR_FREE_IF_NOT_NULL(queue->entries[i].data);
	}
	queue->entries_pos = 0;
	queue->topics_pos = 0;
	queue->dup_count = 0;

	return ret;
}

void rrr_cmodule_dupqueue_count (
		size_t *count,
		size_t *dup_count,
		struct rrr_cmodule_dupqueue *queue
) {
	*count = queue->entries_pos - queue->dup_count;
	*dup_count = queue->dup_count;
}
