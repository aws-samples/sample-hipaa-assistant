package code

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

// DefaultModelID is the Bedrock inference profile for the current Claude Sonnet
// (4.6). The "us." prefix selects US cross-Region inference, which serves
// us-east-2 and other US Regions.
const DefaultModelID = "us.anthropic.claude-sonnet-4-6"

// DefaultRegion is the AWS Region the Bedrock client uses unless overridden.
const DefaultRegion = "us-east-2"

// BedrockAnalyzer reviews source files with a Claude model on Amazon Bedrock via
// the Converse API. It is the only part of the tool that calls an LLM or needs
// AWS credentials; scan and report do not.
type BedrockAnalyzer struct {
	client  *bedrockruntime.Client
	modelID string
}

// NewBedrockAnalyzer builds an analyzer using the default AWS credential chain
// for the given Region (environment, shared config, SSO, IAM role, etc.).
func NewBedrockAnalyzer(ctx context.Context, region, modelID string) (*BedrockAnalyzer, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("load AWS config: %w", err)
	}
	return &BedrockAnalyzer{client: bedrockruntime.NewFromConfig(cfg), modelID: modelID}, nil
}

// Analyze sends one source file to the model and returns its raw response.
func (b *BedrockAnalyzer) Analyze(ctx context.Context, path string, src []byte) (string, error) {
	out, err := b.client.Converse(ctx, &bedrockruntime.ConverseInput{
		ModelId: aws.String(b.modelID),
		System: []types.SystemContentBlock{
			&types.SystemContentBlockMemberText{Value: systemPrompt()},
		},
		Messages: []types.Message{{
			Role:    types.ConversationRoleUser,
			Content: []types.ContentBlock{&types.ContentBlockMemberText{Value: userPrompt(path, src)}},
		}},
		InferenceConfig: &types.InferenceConfiguration{
			MaxTokens:   aws.Int32(4096),
			Temperature: aws.Float32(0),
		},
	})
	if err != nil {
		return "", err
	}
	msg, ok := out.Output.(*types.ConverseOutputMemberMessage)
	if !ok {
		return "", fmt.Errorf("unexpected Converse output type %T", out.Output)
	}
	for _, block := range msg.Value.Content {
		if text, ok := block.(*types.ContentBlockMemberText); ok {
			return text.Value, nil
		}
	}
	return "", fmt.Errorf("no text content in model response")
}

// systemPrompt instructs the model to act as a HIPAA code reviewer that reports
// only the recognized concerns, grounded in verbatim quotes.
func systemPrompt() string {
	var b strings.Builder
	b.WriteString("You are a HIPAA Security Rule code reviewer for software that may handle electronic protected health information (ePHI). ")
	b.WriteString("Report ONLY issues that match one of these concerns; do not invent other categories:\n")
	for _, c := range Concerns() {
		fmt.Fprintf(&b, "- %s (%s): %s\n", c.Citation, c.Topic, c.LookFor)
	}
	b.WriteString("\nReturn ONLY a JSON array, no prose and no markdown fences. Each element is an object with: ")
	b.WriteString(`"citation" (exactly one of the citation codes above, with no brackets, e.g. 164.312(e)(1)), "line" (integer line number), `)
	b.WriteString(`"quote" (a short EXACT substring copied verbatim from the file that proves the issue — do not paraphrase), `)
	b.WriteString(`"issue" (one sentence), and "remediation" (one sentence). `)
	b.WriteString("If there are no issues, return []. Apply judgment about whether a path actually handles ePHI; when unsure, omit it.")
	return b.String()
}

// userPrompt carries the file under review.
func userPrompt(path string, src []byte) string {
	return fmt.Sprintf("File: %s\n```\n%s\n```", path, src)
}
