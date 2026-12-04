#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "detector.h"
#include <time.h>
#define MAX_READ (1024 * 1024)


double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0)
            continue;
        double p = (double)counts[i] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(MAX_READ);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < MAX_READ) {
        ssize_t n = read(fd, buf + total, MAX_READ - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    close(fd);

    if (total == 0) {
        free(buf);
        return 0;
    }

    double h = shannon_entropy(buf, total);
    free(buf);
    return h >= threshold ? 1 : 0;
}
size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    struct dirent *ent;

    while (count < max && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        size_t dlen = strlen(dir);
        size_t nlen = strlen(ent->d_name);
        char *path = malloc(dlen + nlen + 2);
        if (path == NULL)
            break;

        memcpy(path, dir, dlen);
        size_t pos = dlen;
        if (dlen > 0 && dir[dlen - 1] != '/')
            path[pos++] = '/';
        memcpy(path + pos, ent->d_name, nlen + 1);

        struct stat st;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
            looks_encrypted(path, threshold) == 1) {
            flagged[count++] = path;
        } else {
            free(path);
        }
    }

    closedir(d);
    return count;
}
/* ---------- Bonus: burst detector ---------- */

typedef struct {
    char  *path;
    double entropy;
    time_t seen;
} snap_t;

typedef struct {
    snap_t *items;
    size_t  n, cap;
} monitor_t;

/* 0 on success (entropy in *out), -1 on error. Empty file -> 0.0 */
static int file_entropy(const char *path, double *out)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(MAX_READ);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < MAX_READ) {
        ssize_t n = read(fd, buf + total, MAX_READ - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    close(fd);

    *out = shannon_entropy(buf, total);
    free(buf);
    return 0;
}

static snap_t *monitor_find(monitor_t *m, const char *path)
{
    for (size_t i = 0; i < m->n; i++)
        if (strcmp(m->items[i].path, path) == 0)
            return &m->items[i];
    return NULL;
}

static void monitor_add(monitor_t *m, const char *path, double h, time_t now)
{
    if (m->n == m->cap) {
        size_t ncap = m->cap ? m->cap * 2 : 16;
        snap_t *p = realloc(m->items, ncap * sizeof *p);
        if (p == NULL)
            return;
        m->items = p;
        m->cap = ncap;
    }
    char *copy = strdup(path);
    if (copy == NULL)
        return;
    m->items[m->n++] = (snap_t){ copy, h, now };
}

void monitor_free(monitor_t *m)
{
    for (size_t i = 0; i < m->n; i++)
        free(m->items[i].path);
    free(m->items);
    m->items = NULL;
    m->n = m->cap = 0;
}

/* Call repeatedly (zero-init monitor_t first). Returns 1 if at least
 * min_jumps files went from entropy < low to >= high since the previous
 * scan, and that scan was at most window seconds ago. */
int monitor_scan(monitor_t *m, const char *dir, double low, double high,
                 size_t min_jumps, time_t window, time_t now)
{
    if (m == NULL || dir == NULL)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t jumps = 0;
    struct dirent *ent;

    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        size_t dlen = strlen(dir), nlen = strlen(ent->d_name);
        char *path = malloc(dlen + nlen + 2);
        if (path == NULL)
            break;
        memcpy(path, dir, dlen);
        size_t pos = dlen;
        if (dlen > 0 && dir[dlen - 1] != '/')
            path[pos++] = '/';
        memcpy(path + pos, ent->d_name, nlen + 1);

        struct stat st;
        double h;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
            file_entropy(path, &h) == 0) {
            snap_t *s = monitor_find(m, path);
            if (s == NULL) {
                monitor_add(m, path, h, now);
            } else {
                if (s->entropy < low && h >= high && now - s->seen <= window)
                    jumps++;
                s->entropy = h;
                s->seen = now;
            }
        }
        free(path);
    }

    closedir(d);
    return jumps >= min_jumps ? 1 : 0;
}