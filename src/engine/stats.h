#pragma once
// Counts what happened during the run, for summary.json: calls of kernel functions by result
// and caller, and events such as exceptions by kind.
#include <cstdint>
#include <string>

#include "exports/provider.h"

namespace Stats {

// Records a call. Returns how many calls of the function returned this result to this caller
// so far, this one included.
uint64_t RecordCall(const std::string& Function, uint64_t Caller, uint64_t Result, Provider::Signature::Result Kind, bool Handled);

// Counts an occurrence of Key in a category, e.g. ("exceptions", "0xc0000005 at drv+0x1234").
void Count(const std::string& Category, const std::string& Key, uint64_t Amount = 1);

// Counts an occurrence at a guest address, for frequent events: the address is described
// only for the summary.
void CountAt(const char* Category, uint64_t Address);

// JSON for summary.json: an array of functions with their counts, most called first, and an
// object of categories, each an array of keys with their counts.
std::string CallsJson();
std::string CountsJson();

}
