<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

/**
 * How an OpenAI-compatible endpoint is asked for JSON. Not every model behind a gateway supports
 * strict JSON schemas; the answer is validated in PHP in every mode anyway.
 */
class StructuredOutputMode implements OptionSourceInterface
{
    public const JSON_SCHEMA = 'json_schema';
    public const JSON_OBJECT = 'json_object';
    public const PROMPT = 'prompt';

    /**
     * @inheritDoc
     */
    public function toOptionArray(): array
    {
        return [
            ['value' => self::JSON_SCHEMA, 'label' => __('Strict JSON schema (recommended)')],
            ['value' => self::JSON_OBJECT, 'label' => __('JSON object mode, schema described in the prompt')],
            ['value' => self::PROMPT, 'label' => __('Only described in the prompt')],
        ];
    }
}
