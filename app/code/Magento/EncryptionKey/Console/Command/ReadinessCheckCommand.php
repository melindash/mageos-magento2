<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Console\Command;

use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\InspectorInterface;
use Magento\EncryptionKey\Model\Readiness\InspectorList;
use Magento\Framework\Console\Cli;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Read-only report of post-quantum and legacy-crypto readiness.
 */
class ReadinessCheckCommand extends Command
{
    private const OPTION_FORMAT = 'format';
    private const OPTION_SKIP_DATA = 'skip-data';
    private const OPTION_FAIL_ON_WARN = 'fail-on-warn';

    /**
     * @param InspectorList $inspectorList
     */
    public function __construct(
        private readonly InspectorList $inspectorList
    ) {
        parent::__construct();
    }

    /**
     * @inheritDoc
     */
    protected function configure()
    {
        $this->setName('encryption:readiness:check');
        $this->setDescription('Reports post-quantum and legacy-crypto readiness. Read-only.');
        $this->addOption(self::OPTION_FORMAT, null, InputOption::VALUE_REQUIRED, 'table or json', 'table');
        $this->addOption(
            self::OPTION_SKIP_DATA,
            null,
            InputOption::VALUE_NONE,
            'Skip the database scans. They read every row of the customer, admin user, order payment, '
            . 'quote and OAuth tables. Skipped scans are listed and never count as a pass.'
        );
        $this->addOption(
            self::OPTION_FAIL_ON_WARN,
            null,
            InputOption::VALUE_NONE,
            'Exit with a failure code when any check warns.'
        );

        parent::configure();
    }

    /**
     * @inheritDoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $format = (string)$input->getOption(self::OPTION_FORMAT);
        if (!in_array($format, ['table', 'json'], true)) {
            $output->writeln('<error>--format must be table or json.</error>');

            return Cli::RETURN_FAILURE;
        }

        $results = $this->runInspectors($this->inspectorList->getInspectors());
        $dataInspectors = $this->inspectorList->getDataInspectors();
        if ($input->getOption(self::OPTION_SKIP_DATA)) {
            $results[] = new CheckResult(
                'Stored data',
                CheckResult::STATUS_INFO,
                sprintf(
                    '%d database scan(s) skipped (--%s): %s. Stored ciphertext and password hashes were not checked.',
                    count($dataInspectors),
                    self::OPTION_SKIP_DATA,
                    implode(', ', array_keys($dataInspectors))
                )
            );
        } else {
            array_push($results, ...$this->runInspectors($dataInspectors));
        }
        $warnings = count(
            array_filter($results, fn (CheckResult $r): bool => $r->getStatus() === CheckResult::STATUS_WARN)
        );

        if ($format === 'json') {
            $output->writeln(
                json_encode(
                    array_map(fn (CheckResult $r): array => $r->toArray(), $results),
                    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
                ),
                OutputInterface::OUTPUT_RAW
            );
        } else {
            $this->renderTable($output, $results);
            $output->writeln(sprintf('%d check(s), %d warning(s).', count($results), $warnings));
        }

        return $warnings > 0 && $input->getOption(self::OPTION_FAIL_ON_WARN)
            ? Cli::RETURN_FAILURE
            : Cli::RETURN_SUCCESS;
    }

    /**
     * Run inspectors, turning a failure into a warning row so the other results still print.
     *
     * @param InspectorInterface[] $inspectors keyed by di.xml item name
     * @return CheckResult[]
     */
    private function runInspectors(array $inspectors): array
    {
        $results = [];
        foreach ($inspectors as $name => $inspector) {
            try {
                array_push($results, ...$inspector->inspect());
            } catch (\Throwable $e) {
                $results[] = new CheckResult(
                    (string)$name,
                    CheckResult::STATUS_WARN,
                    sprintf('Check failed, result unknown: %s: %s', get_class($e), mb_substr($e->getMessage(), 0, 300))
                );
            }
        }

        return $results;
    }

    /**
     * Print the results as a table.
     *
     * @param OutputInterface $output
     * @param CheckResult[] $results
     * @return void
     */
    private function renderTable(OutputInterface $output, array $results): void
    {
        $styles = [
            CheckResult::STATUS_PASS => '<info>PASS</info>',
            CheckResult::STATUS_WARN => '<comment>WARN</comment>',
            CheckResult::STATUS_INFO => 'INFO',
        ];
        $table = new Table($output);
        $table->setHeaders(['Status', 'Area', 'Detail']);
        $table->setColumnMaxWidth(2, 80);
        foreach ($results as $result) {
            $table->addRow([
                $styles[$result->getStatus()] ?? $this->sanitise($result->getStatus()),
                $this->sanitise($result->getArea()),
                $this->sanitise($result->getDetail()),
            ]);
        }
        $table->render();
    }

    /**
     * Make text safe for the terminal.
     *
     * Details quote configuration values and library version strings, which could carry
     * escape sequences or console formatting tags.
     *
     * @param string $text
     * @return string
     */
    private function sanitise(string $text): string
    {
        return OutputFormatter::escape((string)preg_replace('/[\x00-\x1F\x7F]/', ' ', $text));
    }
}
