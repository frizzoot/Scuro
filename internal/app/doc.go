// Package app is what the scuro command, the terminal dashboard and the MCP
// server share: the actions they ask the daemon to do (Change*), the questions
// and reviews before a change, and the readers that turn daemon answers and
// files into rows to show (projects, routes, policies, storage, kernels, the
// host report). A front end decides how to ask and how to print. This package
// decides what is true and what a change does.
//
// It imports no front end. internal/cli and internal/dashboard import it.
package app
