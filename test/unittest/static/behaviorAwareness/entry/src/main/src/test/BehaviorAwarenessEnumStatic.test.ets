'use static';
/**
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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
import hilog from '@ohos.hilog';
import { describe, it, expect, TestType, Size, Level } from "@ohos/hypium-static/src/main/indexStatic";
import { BusinessError } from '@ohos.base';
import behaviorAwareness from '@ohos.multimodalAwareness.behaviorAwareness';

const TAG: string = 'BehaviorAwarenessEnumStaticTest';
let domain: int = 0x0000;

const logI = (msg: string): void => hilog.info(domain, TAG, msg);
const logE = (msg: string): void => hilog.error(domain, TAG, msg);

export default function behaviorAwarenessEnumStaticTest() {
  describe('BehaviorAwarenessEnumStaticTest', (): void => {
    logI('====> behaviorAwarenessEnumStaticTest describe enter');

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_PERCEPTIONDOMAIN_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_PERCEPTIONDOMAIN_Static_0100
     * @tc.desc Verify all members of PerceptionDomain enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_PERCEPTIONDOMAIN_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testPerceptionDomainEnumValue start');
      try {
        expect(behaviorAwareness.PerceptionDomain.HABIT_AWARENESS).assertEqual('habitAwareness');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testPerceptionDomainEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_PATTERNTYPE_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_PATTERNTYPE_Static_0100
     * @tc.desc Verify all members of PatternType enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_PATTERNTYPE_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testPatternTypeEnumValue start');
      try {
        expect(behaviorAwareness.PatternType.TIME_PATTERN).assertEqual('timePattern');
        expect(behaviorAwareness.PatternType.LOCATION_PATTERN).assertEqual('locationPattern');
        expect(behaviorAwareness.PatternType.EVENT_PATTERN).assertEqual('eventPattern');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testPatternTypeEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_EVENTTYPE_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_EVENTTYPE_Static_0100
     * @tc.desc Verify all members of EventType enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_EVENTTYPE_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testEventTypeEnumValue start');
      try {
        expect(behaviorAwareness.EventType.DAILY_TIME).assertEqual('dailyTime');
        expect(behaviorAwareness.EventType.WEEKLY_TIME).assertEqual('weeklyTime');
        expect(behaviorAwareness.EventType.MONTHLY_TIME).assertEqual('monthlyTime');
        expect(behaviorAwareness.EventType.WORKDAY_TIME).assertEqual('workdayTime');
        expect(behaviorAwareness.EventType.LOCATION).assertEqual('location');
        expect(behaviorAwareness.EventType.APP_LAUNCH).assertEqual('appLaunch');
        expect(behaviorAwareness.EventType.APP_EXIT).assertEqual('appExit');
        expect(behaviorAwareness.EventType.APP_USAGE_SINGLE).assertEqual('appUsageSingle');
        expect(behaviorAwareness.EventType.APP_USAGE_DAILY).assertEqual('appUsageDaily');
        expect(behaviorAwareness.EventType.ALARM_DISMISS).assertEqual('alarmDismiss');
        expect(behaviorAwareness.EventType.CHARGE_START).assertEqual('chargeStart');
        expect(behaviorAwareness.EventType.CHARGE_END).assertEqual('chargeEnd');
        expect(behaviorAwareness.EventType.CHARGE_FULL).assertEqual('chargeFull');
        expect(behaviorAwareness.EventType.BATTERY_ABOVE).assertEqual('batteryAbove');
        expect(behaviorAwareness.EventType.BATTERY_BELOW).assertEqual('batteryBelow');
        expect(behaviorAwareness.EventType.BLUETOOTH_CONNECT).assertEqual('bluetoothConnect');
        expect(behaviorAwareness.EventType.BLUETOOTH_DISCONNECT).assertEqual('bluetoothDisconnect');
        expect(behaviorAwareness.EventType.PHONE_RING).assertEqual('phoneRing');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testEventTypeEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_ACTIONTYPE_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_ACTIONTYPE_Static_0100
     * @tc.desc Verify all members of ActionType enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_ACTIONTYPE_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testActionTypeEnumValue start');
      try {
        expect(behaviorAwareness.ActionType.APP_CLOSE).assertEqual('appClose');
        expect(behaviorAwareness.ActionType.APP_OPEN).assertEqual('appOpen');
        expect(behaviorAwareness.ActionType.EYE_PROTECT_MODE).assertEqual('eyeProtectMode');
        expect(behaviorAwareness.ActionType.DARK_MODE).assertEqual('darkMode');
        expect(behaviorAwareness.ActionType.PERSONAL_HOTSPOT).assertEqual('personalHotspot');
        expect(behaviorAwareness.ActionType.MOBILE_DATA).assertEqual('mobileData');
        expect(behaviorAwareness.ActionType.WIFI).assertEqual('wifi');
        expect(behaviorAwareness.ActionType.AIRPLANE_MODE).assertEqual('airplaneMode');
        expect(behaviorAwareness.ActionType.BLUETOOTH).assertEqual('bluetooth');
        expect(behaviorAwareness.ActionType.NFC).assertEqual('nfc');
        expect(behaviorAwareness.ActionType.ROTATION_LOCK).assertEqual('rotationLock');
        expect(behaviorAwareness.ActionType.POWER_SAVING).assertEqual('powerSaving');
        expect(behaviorAwareness.ActionType.SOUND_MODE).assertEqual('soundMode');
        expect(behaviorAwareness.ActionType.SCREEN_BRIGHTNESS).assertEqual('screenBrightness');
        expect(behaviorAwareness.ActionType.VOLUME).assertEqual('volume');
        expect(behaviorAwareness.ActionType.SHUTDOWN).assertEqual('shutdown');
        expect(behaviorAwareness.ActionType.REBOOT).assertEqual('reboot');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testActionTypeEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_SOUNDMODE_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_SOUNDMODE_Static_0100
     * @tc.desc Verify all members of SoundMode enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_SOUNDMODE_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testSoundModeEnumValue start');
      try {
        expect(behaviorAwareness.SoundMode.VIBRATE).assertEqual('vibrate');
        expect(behaviorAwareness.SoundMode.SILENT).assertEqual('silent');
        expect(behaviorAwareness.SoundMode.RING).assertEqual('ring');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testSoundModeEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_BLUETOOTHDEVICETYPE_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_BLUETOOTHDEVICETYPE_Static_0100
     * @tc.desc Verify all members of BluetoothDeviceType enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_BLUETOOTHDEVICETYPE_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testBluetoothDeviceTypeEnumValue start');
      try {
        expect(behaviorAwareness.BluetoothDeviceType.DEFAULT).assertEqual(0);
        expect(behaviorAwareness.BluetoothDeviceType.CAR).assertEqual(1);
        expect(behaviorAwareness.BluetoothDeviceType.HEADSET).assertEqual(2);
        expect(behaviorAwareness.BluetoothDeviceType.HEARING).assertEqual(3);
        expect(behaviorAwareness.BluetoothDeviceType.GLASSES).assertEqual(4);
        expect(behaviorAwareness.BluetoothDeviceType.WATCH).assertEqual(5);
        expect(behaviorAwareness.BluetoothDeviceType.SPEAKER).assertEqual(6);
        expect(behaviorAwareness.BluetoothDeviceType.OTHERS).assertEqual(7);
      } catch (err) {
        let error = err as BusinessError;
        logE(`testBluetoothDeviceTypeEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_FEEDBACKTYPE_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_FEEDBACKTYPE_Static_0100
     * @tc.desc Verify all members of FeedbackType enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_FEEDBACKTYPE_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testFeedbackTypeEnumValue start');
      try {
        expect(behaviorAwareness.FeedbackType.ACCEPT).assertEqual(0);
        expect(behaviorAwareness.FeedbackType.IGNORE).assertEqual(1);
        expect(behaviorAwareness.FeedbackType.REJECT).assertEqual(2);
        expect(behaviorAwareness.FeedbackType.EDIT).assertEqual(3);
        expect(behaviorAwareness.FeedbackType.NOT_PUSHED).assertEqual(4);
      } catch (err) {
        let error = err as BusinessError;
        logE(`testFeedbackTypeEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_RECURRENCETYPE_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_RECURRENCETYPE_Static_0100
     * @tc.desc Verify all members of RecurrenceType enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_RECURRENCETYPE_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testRecurrenceTypeEnumValue start');
      try {
        expect(behaviorAwareness.RecurrenceType.DAILY).assertEqual('daily');
        expect(behaviorAwareness.RecurrenceType.WEEKLY).assertEqual('weekly');
        expect(behaviorAwareness.RecurrenceType.MONTHLY).assertEqual('monthly');
        expect(behaviorAwareness.RecurrenceType.WORKDAY).assertEqual('workday');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testRecurrenceTypeEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_LOCATIONTYPE_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_LOCATIONTYPE_Static_0100
     * @tc.desc Verify all members of LocationType enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_LOCATIONTYPE_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testLocationTypeEnumValue start');
      try {
        expect(behaviorAwareness.LocationType.HOME).assertEqual('home');
        expect(behaviorAwareness.LocationType.COMPANY).assertEqual('company');
        expect(behaviorAwareness.LocationType.CUSTOM).assertEqual('custom');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testLocationTypeEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_LOCATIONSTATUSTYPE_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_LOCATIONSTATUSTYPE_Static_0100
     * @tc.desc Verify all members of LocationStatusType enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_LOCATIONSTATUSTYPE_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testLocationStatusTypeEnumValue start');
      try {
        expect(behaviorAwareness.LocationStatusType.ENTER).assertEqual('enter');
        expect(behaviorAwareness.LocationStatusType.EXIT).assertEqual('exit');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testLocationStatusTypeEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_OPERATION_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_OPERATION_Static_0100
     * @tc.desc Verify all members of Operation enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_OPERATION_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testOperationEnumValue start');
      try {
        expect(behaviorAwareness.Operation.ON).assertEqual('on');
        expect(behaviorAwareness.Operation.OFF).assertEqual('off');
        expect(behaviorAwareness.Operation.TOGGLE).assertEqual('toggle');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testOperationEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });

    /**
     * @tc.number SUB_MSDP_BehaviorAwareness_ADJUSTMENTDIRECTION_Static_0100
     * @tc.name SUB_MSDP_BehaviorAwareness_ADJUSTMENTDIRECTION_Static_0100
     * @tc.desc Verify all members of AdjustmentDirection enum have correct values.
     * @tc.level Level0
     * @tc.size MediumTest
     * @tc.type Function
     * @co.authored.by.agent
     */
    it('SUB_MSDP_BehaviorAwareness_ADJUSTMENTDIRECTION_Static_0100', TestType.FUNCTION | Size.MEDIUMTEST | Level.LEVEL0, (): void => {
      logI('====> testAdjustmentDirectionEnumValue start');
      try {
        expect(behaviorAwareness.AdjustmentDirection.UP).assertEqual('up');
        expect(behaviorAwareness.AdjustmentDirection.DOWN).assertEqual('down');
      } catch (err) {
        let error = err as BusinessError;
        logE(`testAdjustmentDirectionEnumValue failed. Code: ${error.code}, Message: ${error.message}`);
        expect().assertFail();
      }
    });
  })
}
