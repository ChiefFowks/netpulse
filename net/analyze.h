// Turns raw results into findings (plain-English problem + fix, with technical evidence for Pro mode),
// category scores, an overall 0-100 health score and a letter grade. Pure logic: fully unit-tested.
#pragma once
#include "model.h"

namespace np {

void analyze(Results& r);
std::string gradeFor(int score);
int scoreOf(const Results& r, Category c);   // -1 if not tested

}  // namespace np
