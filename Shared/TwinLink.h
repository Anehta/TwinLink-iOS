// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
char *TLRequest(const char *json);
void TLFree(char *reply);
void TLSend(const void *bytes, int length);
int TLRead(void *bytes, int capacity, int *mesh);
void TLRejected(int mesh);
