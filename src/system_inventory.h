#ifndef SYSTEM_INVENTORY_H
#define SYSTEM_INVENTORY_H

#include <stdio.h>

/* Write the bounded system inventory object using root as the filesystem fixture root. */
int audit_write_inventory_json(FILE *stream, const char *root);

/* Write a standalone inventory document. */
int audit_write_inventory_document(FILE *stream, const char *version, const char *root);

#endif
