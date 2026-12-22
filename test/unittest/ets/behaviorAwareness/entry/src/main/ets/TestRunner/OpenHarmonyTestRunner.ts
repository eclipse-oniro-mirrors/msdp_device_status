/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import TestRunner from '@ohos.application.testRunner';
import AbilityDelegatorRegistry from '@ohos.application.abilityDelegatorRegistry';

let abilityDelegator = undefined;
let abilityDelegatorArguments = undefined;

// 仅白名单内的参数会被拼入 aa start 命令，其余 parameters 项一律忽略。
const TEST_FILTER_KEYS: string[] = [
    '-s class', '-s notClass', '-s suite', '-s it',
    '-s level', '-s testType', '-s size', '-s timeout',
];

function buildTestFilterArguments(parameters: Record<string, string>): string {
    const allowed = new Set<string>(TEST_FILTER_KEYS);
    const segments: string[] = [];
    for (const key of Object.keys(parameters)) {
        if (allowed.has(key)) {
            segments.push(`${key} ${parameters[key]}`);
        }
    }
    return segments.join(' ');
}

async function onAbilityCreateCallback() {
    console.log('[behaviorAwarenessTest] onAbilityCreateCallback');
}

async function addAbilityMonitorCallback(err) {
    console.info('[behaviorAwarenessTest] addAbilityMonitorCallback : ' + JSON.stringify(err));
}

export default class OpenHarmonyTestRunner implements TestRunner {
    constructor() {
    }

    onPrepare() {
        console.info('[behaviorAwarenessTest] OpenHarmonyTestRunner OnPrepare');
    }

    async onRun() {
        console.log('[behaviorAwarenessTest] OpenHarmonyTestRunner onRun run');
        abilityDelegatorArguments = AbilityDelegatorRegistry.getArguments();
        abilityDelegator = AbilityDelegatorRegistry.getAbilityDelegator();
        let testAbilityName = abilityDelegatorArguments.bundleName + '.MainAbility';
        let lMonitor = {
            abilityName: testAbilityName,
            onAbilityCreate: onAbilityCreateCallback,
        };
        abilityDelegator.addAbilityMonitor(lMonitor, addAbilityMonitorCallback);
        let cmd = 'aa start -d 0 -a MainAbility' + ' -b ' + abilityDelegatorArguments.bundleName;
        cmd += ' ' + buildTestFilterArguments(abilityDelegatorArguments.parameters);
        console.info('[behaviorAwarenessTest] cmd : ' + cmd);
        abilityDelegator.executeShellCommand(cmd,
            (err, d) => {
                console.info('[behaviorAwarenessTest] executeShellCommand : err : ' + JSON.stringify(err));
                console.info('[behaviorAwarenessTest] executeShellCommand : data : ' + d.stdResult);
                console.info('[behaviorAwarenessTest] executeShellCommand : exitCode : ' + d.exitCode);
            });
        console.info('[behaviorAwarenessTest] OpenHarmonyTestRunner onRun end');
    }
}
