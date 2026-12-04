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