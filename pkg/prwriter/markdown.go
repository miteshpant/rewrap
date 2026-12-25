// SPDX-License-Identifier: FSL-1.1-ALv2

package prwriter

import "github.com/miteshpant/rewrap/pkg/migrateagent"

// Text from a model or the repository is escaped before it goes into a
// pull request: see migrateagent.MarkdownText.
var (
	oneLine = migrateagent.OneLine
	mdText  = migrateagent.MarkdownText
	mdOwner = migrateagent.MarkdownMention
	mdCode  = migrateagent.MarkdownCode
)
