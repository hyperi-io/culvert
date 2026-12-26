#!/usr/bin/env bash
#  Project:      culvert
#  File:         run-all.sh
#  Purpose:      Run all test suites
#  Language:     Bash
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

#===============================================================================
# Logging
#===============================================================================
log_info()  { printf '\033[0;32m[INFO]\033[0m %s\n' "$*"; }
log_warn()  { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
log_error() { printf '\033[0;31m[ERROR]\033[0m %s\n' "$*" >&2; }
log_header() { printf '\n\033[1;36m========== %s ==========\033[0m\n\n' "$*"; }

#===============================================================================
# Main
#===============================================================================
main() {
    local verbose=""
    local skip_e2e=""
    local failed=0
    local not_run=""

    # Parse arguments
    while [[ $# -gt 0 ]]; do
        case "${1}" in
            -v|--verbose)
                verbose="--verbose"
                shift
                ;;
            --skip-e2e)
                skip_e2e="1"
                shift
                ;;
            -h|--help)
                echo "Usage: ${0} [options]"
                echo ""
                echo "Options:"
                echo "  -v, --verbose   Verbose test output"
                echo "  --skip-e2e      Skip E2E tests (require VPN infrastructure)"
                echo "  -h, --help      Show this help"
                exit 0
                ;;
            *)
                log_error "Unknown option: ${1}"
                exit 1
                ;;
        esac
    done

    log_header "Culvert Test Suite"

    #---------------------------------------------------------------------------
    # Unit Tests
    #---------------------------------------------------------------------------
    log_header "Unit Tests"

    if "${SCRIPT_DIR}/run-unit.sh" ${verbose}; then
        log_info "Unit tests: PASSED"
    else
        log_error "Unit tests: FAILED"
        failed=1
    fi

    #---------------------------------------------------------------------------
    # E2E Tests
    #---------------------------------------------------------------------------
    if [[ -z "${skip_e2e}" ]]; then
        log_header "End-to-End Tests"

        # E2E runs against a self-contained docker-compose stack, the same
        # path CI uses (tests/e2e/conftest.py). Requires Docker.
        if command -v docker >/dev/null 2>&1; then
            if (cd "${SCRIPT_DIR}/.." && pytest tests/e2e/ -m e2e ${verbose}); then
                log_info "E2E tests: PASSED"
            else
                log_error "E2E tests: FAILED"
                failed=1
            fi
        else
            log_warn "E2E tests skipped (Docker not available)"
            log_warn "Run manually with: pytest tests/e2e/ -m e2e"
            not_run="${not_run} e2e"
        fi
    else
        log_warn "E2E tests skipped (--skip-e2e)"
        not_run="${not_run} e2e"
    fi

    #---------------------------------------------------------------------------
    # Integration Tests
    #---------------------------------------------------------------------------
    # They write to an OpenBao: tests/integration/docker-compose.openbao.yml.
    if [[ -n "${CULVERT_TEST_OPENBAO_ADDR:-}" ]]; then
        log_header "Integration Tests"
        if (cd "${SCRIPT_DIR}/.." && pytest tests/integration/ ${verbose}); then
            log_info "Integration tests: PASSED"
        else
            log_error "Integration tests: FAILED"
            failed=1
        fi
    else
        log_warn "Integration tests skipped: set CULVERT_TEST_OPENBAO_ADDR and _TOKEN"
        not_run="${not_run} integration"
    fi

    #---------------------------------------------------------------------------
    # Summary
    #---------------------------------------------------------------------------
    log_header "Test Summary"

    if [[ -n "${not_run}" ]]; then
        log_warn "Tiers NOT run:${not_run}"
    fi
    if [[ ${failed} -ne 0 ]]; then
        log_error "Some tests FAILED"
        exit 1
    fi
    if [[ -n "${not_run}" ]]; then
        log_info "The tiers that ran PASSED"
    else
        log_info "All tests PASSED"
    fi
}

main "$@"
