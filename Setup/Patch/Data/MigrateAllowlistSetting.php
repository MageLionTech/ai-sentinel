<?php
/**
 * Copyright (c) 2026-present Rubén García Rodela
 * Licensed under the Open Software License version 3.0
 * SPDX-License-Identifier: OSL-3.0
 */

declare(strict_types=1);

namespace MageLion\AiSentinel\Setup\Patch\Data;

use MageLion\AiSentinel\Model\Allowlist\AllowlistManager;
use MageLion\AiSentinel\Model\Network\CidrMatcher;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * Moves the old "Never Block" setting (fastly_block/allowlist) to the managed allowlist table.
 * Entries are normalized with the allowlist rules. Ranges wider than the allowlist limits stay in the old setting:
 * the module still honours them locally (not published to the backend) and the doctor warns about them.
 * Values locked in app/etc/config.php or env.php are not touched either.
 */
class MigrateAllowlistSetting implements DataPatchInterface
{
    private const PATH = 'magelion_aisentinel/fastly_block/allowlist';

    /**
     * @param ModuleDataSetupInterface $moduleDataSetup
     * @param CidrMatcher $cidrMatcher
     * @param AllowlistManager $allowlistManager
     */
    public function __construct(
        private readonly ModuleDataSetupInterface $moduleDataSetup,
        private readonly CidrMatcher $cidrMatcher,
        private readonly AllowlistManager $allowlistManager
    ) {
    }

    /**
     * @inheritDoc
     */
    public function apply(): self
    {
        $connection = $this->moduleDataSetup->getConnection();
        $configTable = $this->moduleDataSetup->getTable('core_config_data');
        $allowlistTable = $this->moduleDataSetup->getTable('magelion_aisentinel_allowlist');
        $rows = $connection->fetchAll(
            $connection->select()->from($configTable, ['config_id', 'value'])->where('path = ?', self::PATH)
        );
        $now = gmdate('Y-m-d H:i:s');
        foreach ($rows as $row) {
            $skipped = [];
            foreach ($this->cidrMatcher->parseList((string)$row['value']) as $entry) {
                try {
                    $cidr = $this->allowlistManager->normalize($entry);
                } catch (LocalizedException) {
                    // Too wide for the managed allowlist: keep it in the legacy setting, where it is still honoured.
                    $skipped[] = $entry;
                    continue;
                }
                $connection->insertOnDuplicate($allowlistTable, [
                    'cidr' => $cidr,
                    'comment' => 'Migrated from the "Never Block" setting',
                    'created_by' => 'setup',
                    'sync_status' => 'pending',
                    'created_at' => $now,
                    'updated_at' => $now,
                ], ['updated_at']);
            }
            if ($skipped === []) {
                $connection->delete($configTable, ['config_id = ?' => (int)$row['config_id']]);
                continue;
            }
            $connection->update(
                $configTable,
                ['value' => implode("\n", array_values(array_unique($skipped)))],
                ['config_id = ?' => (int)$row['config_id']]
            );
        }
        return $this;
    }

    /**
     * @inheritDoc
     */
    public static function getDependencies(): array
    {
        return [];
    }

    /**
     * @inheritDoc
     */
    public function getAliases(): array
    {
        return [];
    }
}
