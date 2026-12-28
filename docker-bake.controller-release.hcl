# The controller built from the released, officially signed bundle assets
# rather than from a fresh publication. It is deliberately not a composition
# target: it takes no publisher key, so nothing in the build can sign, and its
# bundles are the bytes a release already shipped. RELEASED_BUNDLES_DIR is a
# directory laid out by the release-bundle materializer; RELEASED_NODE_DIR holds
# the release's own controller `ryeosd` and its record (`bin/ryeosd`,
# `share/ryeos/binaries.yaml`); VERSION names the release they came from. The image is deployed by digest.
variable "VERSION" { default = "" }
variable "SOURCE_DATE_EPOCH" { default = "" }
variable "VCS_REF" { default = "unknown" }
variable "BUILD_DATE" { default = "unknown" }
variable "CARGO_BUILD_JOBS" { default = "" }
variable "IMAGE_PREFIX" { default = "ryeos" }
variable "RELEASED_BUNDLES_DIR" { default = "" }
variable "RELEASED_NODE_DIR" { default = "" }
variable "OFFICIAL_PUBLISHER_FP" { default = "" }

target "hosted-controller-released" {
  context    = "."
  dockerfile = "Dockerfile.release"
  platforms  = ["linux/amd64"]
  target     = "ryeos-hosted-controller-released"
  contexts = {
    released-bundles = RELEASED_BUNDLES_DIR
    released-node    = RELEASED_NODE_DIR
  }
  args = {
    VERSION               = VERSION
    SOURCE_DATE_EPOCH     = SOURCE_DATE_EPOCH
    VCS_REF               = VCS_REF
    BUILD_DATE            = BUILD_DATE
    CARGO_BUILD_JOBS      = CARGO_BUILD_JOBS
    OFFICIAL_PUBLISHER_FP = OFFICIAL_PUBLISHER_FP
  }
  tags = ["${IMAGE_PREFIX}-hosted-controller:release-v${VERSION}"]
  attest = [
    "type=provenance,mode=max",
    "type=sbom",
  ]
}
