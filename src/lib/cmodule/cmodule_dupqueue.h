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

#ifndef RRR_CMODULE_DUPQUEUE_H
#define RRR_CMODULE_DUPQUEUE_H

struct rrr_cmodule_dupqueue_entry;
struct rrr_cmodule_dupqueue;

int rrr_cmodule_dupqueue_new (
		struct rrr_cmodule_dupqueue **res
);
void rrr_cmodule_dupqueue_destroy (
		struct rrr_cmodule_dupqueue *queue
);
int rrr_cmodule_dupqueue_put (
		struct rrr_cmodule_dupqueue *queue,
		const char *topic,
		size_t topic_len,
		const void *data,
		size_t data_size
);
int rrr_cmodule_dupqueue_read_and_clear (
		struct rrr_cmodule_dupqueue *queue,
		int (*callback)(const void *data, size_t data_size, void *arg),
		void *callback_arg
);
void rrr_cmodule_dupqueue_count (
		size_t *count,
		size_t *dup_count,
		struct rrr_cmodule_dupqueue *queue
);

#endif /* RRR_CMODULE_DUPQUEUE_H */
