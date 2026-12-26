# Exact test2json stream from one package and one selected root. Package
# success is not evidence of an executed test; no skip/fail/extra events.
def package_name: "github.com/GoCodeAlone/workflow-plugin-compute-container/container";
def root_test: "TestManagedContainerdRuntimeRealQualification";
def is_package: (.Test // "") == "";
def is_root: .Test == root_test;
def indices($action; $package):
  [to_entries[] | select(.value.Action == $action and (if $package then (.value | is_package) else (.value | is_root) end)) | .key];
(length > 0) and
all(.[]; .Package == package_name and
  ((is_package and (.Action == "start" or .Action == "output" or .Action == "pass")) or
   (is_root and (.Action == "run" or .Action == "output" or .Action == "pass")))) and
(indices("start"; true)) as $start |
(indices("run"; false)) as $run |
(indices("pass"; false)) as $passed |
(indices("pass"; true)) as $finish |
([$start,$run,$passed,$finish] | all(.[];length==1)) and
$start[0] < $run[0] and $run[0] < $passed[0] and $passed[0] < $finish[0] and
$start[0] == 0 and $finish[0] == (length - 1)
