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

#include "car_awareness_server.h"

#include <dlfcn.h>
#include <string>
#include <unordered_set>
#include "devicestatus_define.h"

#include "accesstoken_kit.h"
#include "ipc_skeleton.h"
#include "privacy_kit.h"
#include "tokenid_kit.h"

#undef LOG_TAG
#define LOG_TAG "CarAwarenessServer"

using OHOS::Security::AccessToken::AccessTokenKit;
using OHOS::Security::AccessToken::ATokenTypeEnum;
using OHOS::Security::AccessToken::PermissionState;
using OHOS::Security::AccessToken::TokenIdKit;

namespace OHOS {
namespace Msdp {
namespace DeviceStatus {
namespace {
const std::string SPATIALACTION_PERMISSION = "ohos.permission.vehicle.MMA_SPATIALACTION";
const std::string WEATHER_PERMISSION = "ohos.permission.vehicle.MMA_WEATHER";
const std::string ENERGYREFILL_PERMISSION = "ohos.permission.vehicle.MMA_ENERGYREFILL";
const std::string OCCUPANT_PERMISSION = "ohos.permission.vehicle.MMA_OCCUPANT";
const std::string CARSTATUS_PERMISSION = "ohos.permission.vehicle.MMA_CARSTATUS";
const std::string CAR_AWARENESS_LIB_PATH = "/system/lib64/libcar_awareness_service.z.so";
const std::string CLIENT_PID_KEY = "client_pid";
const std::string THREAD_NAME = "CAR_AWARENESS_CALLBACK_HANDLER";

constexpr int32_t CAR_AWARENESS_SERVICE_ERR = 34000001;
constexpr int32_t CAR_AWARENESS_SPECIFIC_ERR = 34000002;

constexpr int32_t TYPE_SPATIAL_MOTION = 101;
constexpr int32_t TYPE_REALTIME_WEATHER = 102;
constexpr int32_t TYPE_REFULING = 103;
constexpr int32_t TYPE_MULTI_SPATIAL_MOTION = 104;
constexpr int32_t TYPE_SPATIAL_POINT = 201;
constexpr int32_t TYPE_SPATIAL_GESTURE = 202;
constexpr int32_t TYPE_CAR_STATUS = 203;
constexpr int32_t TYPE_HABIT_RECOMMENDATION = 204;
constexpr int32_t TYPE_SPATIAL_DRAW = 205;
constexpr int32_t TYPE_GESTURE_CLOSEDOOR = 206;
constexpr int32_t TYPE_OCCUPANT_SENSE = 207;
constexpr int32_t TYPE_DANGEROUS_BEHAVIOR = 208;
constexpr int32_t TYPE_OCCUPANT_BODYSHAPE = 209;

constexpr int32_t SYSTEM_API_TYPES_START = 200;

const std::map<int32_t, std::string> FEATURE_TYPE_TO_NAME = {
    {TYPE_SPATIAL_MOTION, "SpatialMotion"},
    {TYPE_MULTI_SPATIAL_MOTION, "MultiSpatialMotion"},
    {TYPE_REALTIME_WEATHER, "RealTimeWeather"},
    {TYPE_REFULING, "Refueling"},
    {TYPE_SPATIAL_POINT, "SpatialPoint"},
    {TYPE_SPATIAL_GESTURE, "SpatialGesture"},
    {TYPE_CAR_STATUS, "CarStatus"},
    {TYPE_HABIT_RECOMMENDATION, "HabitRecommendation"},
    {TYPE_SPATIAL_DRAW, "SpatialDraw"},
    {TYPE_GESTURE_CLOSEDOOR, "GestureCloseDoor"},
    {TYPE_OCCUPANT_SENSE, "OccupantSense"},
    {TYPE_DANGEROUS_BEHAVIOR, "DangerousBehavior"},
    {TYPE_OCCUPANT_BODYSHAPE, "OccupantBodyshape"}
};

const std::map<std::string, int32_t> FEATURE_NAME_TO_TYPE = {
    {"SpatialMotion", TYPE_SPATIAL_MOTION},
    {"MultiSpatialMotion", TYPE_MULTI_SPATIAL_MOTION},
    {"RealTimeWeather", TYPE_REALTIME_WEATHER},
    {"Refueling", TYPE_REFULING},
    {"SpatialPoint", TYPE_SPATIAL_POINT},
    {"SpatialGesture", TYPE_SPATIAL_GESTURE},
    {"CarStatus", TYPE_CAR_STATUS},
    {"HabitRecommendation", TYPE_HABIT_RECOMMENDATION},
    {"SpatialDraw", TYPE_SPATIAL_DRAW},
    {"GestureCloseDoor", TYPE_GESTURE_CLOSEDOOR},
    {"OccupantSense", TYPE_OCCUPANT_SENSE},
    {"DangerousBehavior", TYPE_DANGEROUS_BEHAVIOR},
    {"OccupantBodyshape", TYPE_OCCUPANT_BODYSHAPE}
};

const std::unordered_set<std::string> CONDITIONAL_FEATURES = {"OccupantSense"};

// 订阅权限注册表：新增 type 只需在此登记，新增权限只需复用/新增权限常量
const std::map<int32_t, std::string> SUB_PERMISSION_RULES = {
    // 200 以下：系统应用直接放行，非系统应用校验权限
    {TYPE_SPATIAL_MOTION, SPATIALACTION_PERMISSION},
    {TYPE_MULTI_SPATIAL_MOTION, SPATIALACTION_PERMISSION},
    {TYPE_REALTIME_WEATHER, WEATHER_PERMISSION},
    {TYPE_REFULING, ENERGYREFILL_PERMISSION},
    // 200 及以上：必须是系统应用，部分类型还需额外校验权限
    {TYPE_SPATIAL_POINT, SPATIALACTION_PERMISSION},
    {TYPE_SPATIAL_GESTURE, SPATIALACTION_PERMISSION},
    {TYPE_SPATIAL_DRAW, SPATIALACTION_PERMISSION},
    {TYPE_GESTURE_CLOSEDOOR, SPATIALACTION_PERMISSION},
    {TYPE_CAR_STATUS, CARSTATUS_PERMISSION},
    {TYPE_HABIT_RECOMMENDATION, ""},
    {TYPE_OCCUPANT_SENSE, OCCUPANT_PERMISSION},
    {TYPE_DANGEROUS_BEHAVIOR, OCCUPANT_PERMISSION},
    {TYPE_OCCUPANT_BODYSHAPE, OCCUPANT_PERMISSION}
};
}  // namespace

CarAwarenessServer::CarAwarenessServer()
{
    auto runner = AppExecFwk::EventRunner::Create(THREAD_NAME, AppExecFwk::ThreadMode::FFRT);
    eventHandler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
}

CarAwarenessServer::~CarAwarenessServer()
{
    UnloadAlgoLib();
    eventHandler_.reset();
}

int32_t CarAwarenessServer::CheckPermission(const CallingContext &context, const std::string &requiredPermission)
{
    if (AccessTokenKit::VerifyAccessToken(context.fullTokenId, requiredPermission) !=
        PermissionState::PERMISSION_GRANTED) {
        FI_HILOGI("Permission denied : %{public}s", requiredPermission.c_str());
        return COMMON_PERMISSION_CHECK_ERROR;
    }
    return RET_OK;
}

bool CarAwarenessServer::CheckSystemCall(const CallingContext &context)
{
    auto flag = AccessTokenKit::GetTokenTypeFlag(context.tokenId);
    if ((flag == ATokenTypeEnum::TOKEN_NATIVE) || (flag == ATokenTypeEnum::TOKEN_SHELL)) {
        FI_HILOGI("system service calling, flag:%{public}u", flag);
        return true;
    }

    // 对于HAP校验是否system
    return TokenIdKit::IsSystemAppByFullTokenID(context.fullTokenId);
}

int32_t CarAwarenessServer::CheckSubPermissionByType(const CallingContext &context, int32_t type)
{
    auto ruleIt = SUB_PERMISSION_RULES.find(type);
    if (ruleIt == SUB_PERMISSION_RULES.end()) {
        FI_HILOGE("unhandled type:%{public}d", type);
        // 未注册的系统类型直接返回错误
        return CAR_AWARENESS_SPECIFIC_ERR;
    }
    const std::string &permission = ruleIt->second;
    bool isSystem = CheckSystemCall(context);
    if (type >= SYSTEM_API_TYPES_START) {
        if (!isSystem) {
            return COMMON_NOT_SYSTEM_APP;
        }
        if (permission.empty()) {
            return RET_OK;
        }
        int32_t ret = CheckPermission(context, permission);
        return ret != RET_OK ? CAR_AWARENESS_SERVICE_ERR : RET_OK;
    } else {
        if (isSystem) {
            return RET_OK;
        }
        return CheckPermission(context, permission);
    }
}

void CarAwarenessServer::OnResultFromAlgo(const std::string &featureName, const std::string &result)
{
    if (eventHandler_ == nullptr) {
        FI_HILOGE("event handler is null");
        return;
    }

    eventHandler_->PostTask([this, featureName, result] {
        std::vector<CarAwarenessClientInfo> callbacks;
        int32_t type = 0;
        {
            std::lock_guard<std::mutex> lock(callbackMtx_);

            // 对条件触发特性：更新缓存结果
            if (CONDITIONAL_FEATURES.count(featureName) != 0) {
                algoResultCache_[featureName] = result;
            }

            auto cbIt = callbacks_.find(featureName);
            if (cbIt == callbacks_.end()) {
                FI_HILOGW("No callback found for featureName:%{public}s", featureName.c_str());
                return;
            }
            callbacks = cbIt->second;

            auto it = FEATURE_NAME_TO_TYPE.find(featureName);
            if (it == FEATURE_NAME_TO_TYPE.end()) {
                FI_HILOGE("unknown feature name: %{public}s", featureName.c_str());
                return;
            }
            type = it->second;
        }

        CarAwarenessEvent event;
        event.type = type;
        event.eventData = result;
        for (auto const &clientInfo : callbacks) {
            clientInfo.cb->OnAwarenessEvent(event);
        }
    });
}

int32_t CarAwarenessServer::AddClientToCallbacks(const std::string &featureName, CarAwarenessClientInfo &info)
{
    auto &callbacks = callbacks_[featureName];

    // 理论上一个pid只能对一个type的特性做一个订阅，如果重复了，不允许订阅
    for (auto &clientInfo : callbacks) {
        if (clientInfo.pid == info.pid) {  // pid 相同
            FI_HILOGW("duplicate subscribe, featureName:%{public}s", featureName.c_str());
        }
    }
    if (!AddDeathRecipient(info.cb)) {
        FI_HILOGE("AddDeathRecipient failed");
        return RET_ERR;
    }
    callbacks.push_back(info);
    return RET_OK;
}

bool CarAwarenessServer::loadAndCheckAlgoLib()
{
    if (LoadAlgoLib() != RET_OK) {
        FI_HILOGE("LoadAlgoLib failed");
        return false;
    }
    if (algoHandle_.pAlgorithm == nullptr) {
        FI_HILOGE("algoHandle_.pAlgorithm is nullptr");
        return false;
    }

    return true;
}

int32_t CarAwarenessServer::SubscribeAlgo(const std::string &featureName, const CarAwarenessOption &option)
{
    std::lock_guard<std::mutex> lockGrd(algoMtx_);
    if (!loadAndCheckAlgoLib()) {
        return RET_ERR;
    }

    if (algoCb_ == nullptr) {
        algoCb_ = [this](const std::string &featureName, const std::string &result) {
            this->OnResultFromAlgo(featureName, result);
        };
    }
    CarAwareness::CarAwarenessOptions convertedOption;
    convertedOption.metadata_keys = option.entityInfo;
    return algoHandle_.pAlgorithm->OnCarAwareness(featureName, algoCb_, convertedOption);
}

void CarAwarenessServer::NotifyClientCached(int32_t type, const sptr<ICarAwarenessCallback> &cb)
{
    auto it = FEATURE_TYPE_TO_NAME.find(type);
    if (it == FEATURE_TYPE_TO_NAME.end()) {
        FI_HILOGE("unknown feature type: %{public}d", type);
        return;
    }

    auto resultIt = algoResultCache_.find(it->second);
    if (resultIt == algoResultCache_.end()) {
        FI_HILOGD("no need to notify client with cached result, feature: %{public}s", it->second.c_str());
        return;
    }

    if (resultIt->second.empty()) {
        FI_HILOGE("cache result is empty, feature: %{public}s", it->second.c_str());
        return;
    }

    CarAwarenessEvent event;
    event.type = type;
    event.eventData = resultIt->second;

    if (eventHandler_ == nullptr) {
        FI_HILOGE("event handler is null");
        return;
    }
    eventHandler_->PostTask([event, cb] {
        cb->OnAwarenessEvent(event);
    });
}

int32_t CarAwarenessServer::SubscribeCapability(const CallingContext &context, int32_t type,
                                                const CarAwarenessOption &option, const sptr<ICarAwarenessCallback> &cb)
{
    if (cb == nullptr) {
        FI_HILOGE("cb is nullptr");
        return RET_ERR;
    }

    // permission
    int32_t permissionCheckResult = CheckSubPermissionByType(context, type);
    if (permissionCheckResult != RET_OK) {
        return permissionCheckResult;
    }

    auto it = FEATURE_TYPE_TO_NAME.find(type);
    if (it == FEATURE_TYPE_TO_NAME.end()) {
        FI_HILOGE("unknown feature type:%{public}d", type);
        return CAR_AWARENESS_SPECIFIC_ERR;
    }

    std::string featureName = it->second;
    pid_t callingPid = context.pid;

    FI_HILOGI("callingpid:%{public}d", callingPid);

    if (type == TYPE_CAR_STATUS) {
        CarAwarenessOption optionWithPid = option;
        optionWithPid.entityInfo[CLIENT_PID_KEY] = std::to_string(callingPid);
        return SubscribeCarStatusWithOption(featureName, callingPid, optionWithPid, cb);
    }

    CarAwarenessClientInfo clientInfo = {.pid = callingPid, .cb = cb};
    {
        std::lock_guard<std::mutex> lock(callbackMtx_);
        auto it = callbacks_.find(featureName);
        if (it != callbacks_.end()) {  // 算法已订阅，把client添加到callback列表
            NotifyClientCached(type, cb); // 条件触发的feature：回调缓存结果
            return AddClientToCallbacks(featureName, clientInfo);
        }

        // 算法未订阅，把client添加到callback列表，然后启动算法
        FI_HILOGI("Add new client and start algo type:%{public}d", type);
        callbacks_[featureName] = std::vector<CarAwarenessClientInfo>();
        if (AddClientToCallbacks(featureName, clientInfo) != RET_OK) {
            callbacks_.erase(featureName);
            return RET_ERR;
        }
    }

    // 启动算法并订阅结果
    int32_t algoRet = SubscribeAlgo(featureName);
    if (algoRet != RET_OK) { // 订阅失败的时候删除添加的client回调
        EraseCallback(featureName, callingPid);
    }

    FI_HILOGI("start algo result:%{public}d, type:%{public}d", algoRet, type);
    return algoRet;
}

int32_t CarAwarenessServer::UnSubscribeCapability(const CallingContext &context, int32_t type,
                                                  const CarAwarenessOption &option,
                                                  const sptr<ICarAwarenessCallback> &cb)
{
    // permission
    int32_t permissionCheckResult = CheckSubPermissionByType(context, type);
    if (permissionCheckResult != RET_OK) {
        return permissionCheckResult;
    }

    pid_t callingPid = context.pid;
    FI_HILOGI("callingpid:%{public}d type:%{public}d", callingPid, type);

    if (FEATURE_TYPE_TO_NAME.find(type) == FEATURE_TYPE_TO_NAME.end()) {
        FI_HILOGW("unknown feature type:%{public}d", type);
        return RET_OK;
    }
    
    std::string featureName = FEATURE_TYPE_TO_NAME.at(type);

    if (type == TYPE_CAR_STATUS) {
        return UnSubscribeCarStatus(featureName, callingPid, option);
    }

    EraseCallback(FEATURE_TYPE_TO_NAME.at(type), callingPid);
    return RET_OK;
}

int32_t CarAwarenessServer::UpdateSpatialActionStatus(const CallingContext &context, int32_t eventId)
{
    std::lock_guard<std::mutex> lockGrd(algoMtx_);

    // permission
    if (!CheckSystemCall(context)) {
        FI_HILOGE("not system calling");
        return COMMON_NOT_SYSTEM_APP;
    }
    if (CheckPermission(context, SPATIALACTION_PERMISSION) != RET_OK) {
        FI_HILOGE("no permission");
        return COMMON_PERMISSION_CHECK_ERROR;
    }

    if (!loadAndCheckAlgoLib()) {
        return RET_ERR;
    }

    bool isEnable = (eventId != 0);
    int32_t result = algoHandle_.pAlgorithm->UpdateSpatialActionStatus(isEnable);
    FI_HILOGI("eventId:%{public}d, result:%{public}d", eventId, result);
    return result;
}

int32_t CarAwarenessServer::UpdateSpatialActionZone(const CallingContext &context, int32_t zoneId)
{
    // permission
    if (!CheckSystemCall(context)) {
        FI_HILOGE("not system calling");
        return COMMON_NOT_SYSTEM_APP;
    }
    if (CheckPermission(context, SPATIALACTION_PERMISSION) != RET_OK) {
        FI_HILOGE("no permission");
        return COMMON_PERMISSION_CHECK_ERROR;
    }

    std::lock_guard<std::mutex> lockGrd(algoMtx_);
    if (!loadAndCheckAlgoLib()) {
        return RET_ERR;
    }

    int32_t result = algoHandle_.pAlgorithm->UpdateSpatialActionZone(zoneId);
    FI_HILOGI("zoneId:%{public}d ,result:%{public}d", zoneId, result);
    return result;
}

int32_t CarAwarenessServer::GetSupportCapabilityList(const CallingContext &context,
                                                     std::vector<std::string> &capabilities)
{
    (void)context;
    std::lock_guard<std::mutex> lockGrd(algoMtx_);
    if (!loadAndCheckAlgoLib()) {
        return RET_ERR;
    }

    algoHandle_.pAlgorithm->GetAllCapability(capabilities);
    FI_HILOGI("get support capabilities success, size:%{public}zu", capabilities.size());
    return RET_OK;
}

int32_t CarAwarenessServer::GetCarAwareness(const CallingContext &context, int32_t type,
                                            const CarAwarenessOption &option, std::vector<CarAwarenessEvent> &events)
{
    if (!CheckSystemCall(context)) {
        FI_HILOGE("not system calling");
        return COMMON_NOT_SYSTEM_APP;
    }

    std::lock_guard<std::mutex> lockGrd(algoMtx_);
    if (!loadAndCheckAlgoLib()) {
        return RET_ERR;
    }
    
    if (type == TYPE_CAR_STATUS) {
        std::vector<std::string> results;
        CarAwareness::CarAwarenessOptions convertedOption;
        convertedOption.metadata_keys = option.entityInfo;
        if (algoHandle_.pAlgorithm == nullptr) {
            FI_HILOGE("algoHandle_.pAlgorithm is nullptr");
            return RET_ERR;
        }
        int32_t ret = algoHandle_.pAlgorithm->GetCarAwareness("CarStatus", convertedOption, results);
        if (ret != 0) {
            FI_HILOGE("GetCarAwareness failed, ret=%{public}d", ret);
            return RET_ERR;
        }
        CarAwarenessEvent event;
        event.type = TYPE_CAR_STATUS;
        // 根据报文取result的第一个数，作为后续处理需要的关键数据
        event.eventData = results.empty() ? "[]" : results[0];
        events.push_back(event);
        return RET_OK;
    }

    return RET_OK;
}

bool CarAwarenessServer::AddDeathRecipient(const sptr<ICarAwarenessCallback> &cb)
{
    auto remoteObj = cb ? cb->AsObject() : nullptr;
    if (remoteObj == nullptr) {
        FI_HILOGE("remoteObj is nullptr");
        return false;
    }

    if (deathRecipient_ == nullptr) {
        auto diedFunc = [this](const wptr<IRemoteObject> &remote) { this->OnCarAwarenessCallbackDied(remote); };
        deathRecipient_ = new (std::nothrow) CarAwarenessRemoteDeathRecipient(diedFunc);
        if (deathRecipient_ == nullptr) {
            FI_HILOGE("new CarAwarenessRemoteDeathRecipient failed");
            return false;
        }
    }

    if (!remoteObj->AddDeathRecipient(deathRecipient_)) {
        FI_HILOGE("AddDeathRecipient failed");
        return false;
    }

    return true;
}

void CarAwarenessServer::RemoveDeathRecipient(const sptr<ICarAwarenessCallback> &cb)
{
    auto remoteObj = cb ? cb->AsObject() : nullptr;
    if (remoteObj == nullptr || deathRecipient_ == nullptr) {
        FI_HILOGE("remoteObj or deathRecipient_ is nullptr");
        return;
    }

    remoteObj->RemoveDeathRecipient(deathRecipient_);
    FI_HILOGI("death recipient removed");
}

void CarAwarenessServer::UnSubscribeAlgo(const std::string &featureName)
{
    std::lock_guard<std::mutex> lockGrd(algoMtx_);
    if (!loadAndCheckAlgoLib()) {
        return;
    }
    algoHandle_.pAlgorithm->OffCarAwareness(featureName);
    if (CONDITIONAL_FEATURES.count(featureName) != 0) {
        algoResultCache_.erase(featureName);  // off 时候清除缓存
    }
    FI_HILOGI("unsubscribe algo success, capability=%{public}s", featureName.c_str());
}

bool CarAwarenessServer::EraseCallback(const std::string &featureName, pid_t clientPid)
{
    std::lock_guard<std::mutex> lock(callbackMtx_);
    FI_HILOGI("featureName:%{public}s, clientPid:%{public}d", featureName.c_str(), clientPid);
    auto it = callbacks_.find(featureName);
    if (it == callbacks_.end()) {
        FI_HILOGI("feature name %{public}s do not have any callbacks", featureName.c_str());
        return false;
    }
    auto &callbacks = it->second;
    for (auto pos = callbacks.begin(); pos != callbacks.end();) {
        if (pos->pid == clientPid) {
            RemoveDeathRecipient(pos->cb);
            pos = callbacks.erase(pos);
        } else {
            ++pos;
        }
    }

    if (callbacks.empty()) {
        UnSubscribeAlgo(featureName);
        callbacks_.erase(it);
    }
    return true;
}

void CarAwarenessServer::OnCarAwarenessCallbackDied(const wptr<IRemoteObject> &remote)
{
    FI_HILOGI("recv death notice");
    auto client = remote.promote();
    if (client == nullptr) {
        FI_HILOGE("promote failed");
        return;
    }

    std::lock_guard<std::mutex> lock(callbackMtx_);
    for (auto it = callbacks_.begin(); it != callbacks_.end();) {
        auto &callbacks = it->second;
        for (auto cb = callbacks.begin(); cb != callbacks.end();) {
            if (cb->cb && cb->cb->AsObject() == client) {
                cb = callbacks.erase(cb);
            } else {
                ++cb;
            }
        }

        if (callbacks.empty()) {
            UnSubscribeAlgo(it->first);
            it = callbacks_.erase(it);
        } else {
            ++it;
        }
    }

    client->RemoveDeathRecipient(deathRecipient_);
    FI_HILOGW("clean up dead callback");
}

int32_t CarAwarenessServer::LoadAlgoLib()
{
    if (algoHandle_.pAlgorithm != nullptr) {
        return RET_OK;
    }

    char realCanonicalPath[PATH_MAX] = { 0 };
    if (realpath(CAR_AWARENESS_LIB_PATH.data(), realCanonicalPath) == nullptr) {
        FI_HILOGE("not canonical path");
        return RET_ERR;
    }

    algoHandle_.handle = dlopen(realCanonicalPath, RTLD_LAZY);
    if (algoHandle_.handle == nullptr) {
        FI_HILOGE("dlopen failed, errmsg: %{public}s", dlerror());
        return RET_ERR;
    }

    algoHandle_.create =
        reinterpret_cast<CarAwareness::CreateCarAwarenessMgrFuncPtr>(dlsym(algoHandle_.handle, "CreateInstance"));
    if (algoHandle_.create == nullptr) {
        FI_HILOGE("get create fail, error:%{public}s", dlerror());
        dlclose(algoHandle_.handle);
        algoHandle_.Clear();
        return RET_ERR;
    }

    algoHandle_.destroy = reinterpret_cast<void (*)()>(dlsym(algoHandle_.handle, "Destroy"));
    if (algoHandle_.destroy == nullptr) {
        FI_HILOGE("get destroy fail, error:%{public}s", dlerror());
        dlclose(algoHandle_.handle);
        algoHandle_.Clear();
        return RET_ERR;
    }

    algoHandle_.pAlgorithm = algoHandle_.create();
    if (algoHandle_.pAlgorithm == nullptr) {
        FI_HILOGE("get pAlgorithm fail");
        dlclose(algoHandle_.handle);
        algoHandle_.Clear();
        return RET_ERR;
    }

    int32_t ret = algoHandle_.pAlgorithm->Initialize();
    if (ret != RET_OK) {
        algoHandle_.destroy();
        dlclose(algoHandle_.handle);
        algoHandle_.Clear();
        FI_HILOGE("Initialize failed with code:%{public}d", ret);
    }
    FI_HILOGI("Initialize success");
    return ret;
}

int32_t CarAwarenessServer::UnloadAlgoLib()
{
    if (algoHandle_.pAlgorithm != nullptr && algoHandle_.destroy != nullptr) {
        algoHandle_.destroy();
    }
    if (algoHandle_.handle != nullptr) {
        dlclose(algoHandle_.handle);
    }
    algoHandle_.Clear();
    return RET_OK;
}

int32_t CarAwarenessServer::SubscribeCarStatusWithOption(const std::string &featureName, pid_t callingPid,
    const CarAwarenessOption &option, const sptr<ICarAwarenessCallback> &cb)
{
    if (IsOptionEmpty(option)) {
        FI_HILOGE("CarStatus option is empty");
        return RET_ERR;
    }

    bool existingClientUpdated = false;
    {
        std::lock_guard<std::mutex> lock(callbackMtx_);
        auto it = callbacks_.find(featureName);
        if (it != callbacks_.end()) {
            for (auto &clientInfo : it->second) {
                int32_t result = UpdateExistingCarStatusClient(featureName, callingPid, option, cb, clientInfo);
                if (result == RET_OK) {
                    existingClientUpdated = true;
                    break;
                }
            }
        }
    }

    if (existingClientUpdated) {
        std::lock_guard<std::mutex> lockGrd(algoMtx_);
        if (algoHandle_.pAlgorithm != nullptr) {
            CarAwareness::CarAwarenessOptions convertedOption;
            convertedOption.metadata_keys = option.entityInfo;
            algoHandle_.pAlgorithm->OnCarAwareness(featureName, algoCb_, convertedOption);
        }
        return RET_OK;
    }

    CarAwarenessClientInfo clientInfo = {
        .pid = callingPid,
        .cb = cb,
        .option = option
    };

    if (!AddDeathRecipient(cb)) {
        FI_HILOGE("AddDeathRecipient failed");
        return RET_ERR;
    }

    {
        std::lock_guard<std::mutex> lock(callbackMtx_);
        callbacks_[featureName].push_back(clientInfo);
    }

    int32_t algoRet = SubscribeAlgo(featureName, option);
    if (algoRet != RET_OK) {
        std::lock_guard<std::mutex> lock(callbackMtx_);
        callbacks_[featureName].pop_back();
        RemoveDeathRecipient(cb);
        return algoRet;
    }

    return RET_OK;
}

bool CarAwarenessServer::IsOptionEmpty(const CarAwarenessOption &option)
{
    return option.entityInfo.empty();
}

int32_t CarAwarenessServer::UpdateExistingCarStatusClient(
    const std::string &featureName, pid_t callingPid,
    const CarAwarenessOption &option, const sptr<ICarAwarenessCallback> &cb,
    CarAwarenessClientInfo &clientInfo)
{
    if (clientInfo.pid != callingPid) {
        FI_HILOGI("clientInfo pid is not match for calling pid:%{public}d", callingPid);
        return RET_ERR;
    }
    clientInfo.cb = cb;
    clientInfo.option = option;
    return RET_OK;
}

int32_t CarAwarenessServer::UnSubscribeCarStatus(const std::string &featureName, pid_t callingPid,
    const CarAwarenessOption &option)
{
    std::lock_guard<std::mutex> lock(callbackMtx_);
    auto it = callbacks_.find(featureName);
    if (it == callbacks_.end()) {
        return RET_OK;
    }

    auto &callbacks = it->second;
    sptr<ICarAwarenessCallback> cbToRemove = nullptr;
    
    for (size_t i = 0; i < callbacks.size(); ++i) {
        if (callbacks[i].pid == callingPid) {
            cbToRemove = callbacks[i].cb;
            RemoveDeathRecipient(callbacks[i].cb);
            callbacks.erase(callbacks.begin() + i);
            FI_HILOGI("Erased callback for pid:%{public}d", callingPid);
            break;
        }
    }

    if (callbacks.empty()) {
        callbacks_.erase(it);
        std::lock_guard<std::mutex> lockGrd(algoMtx_);
        if (algoHandle_.pAlgorithm != nullptr) {
            FI_HILOGI("Erase all callbacks");
            algoHandle_.pAlgorithm->OffCarAwareness(featureName);
        }
    } else {
        if (cbToRemove != nullptr) {
            std::lock_guard<std::mutex> lockGrd(algoMtx_);
            if (algoHandle_.pAlgorithm != nullptr) {
                CarAwareness::CarAwarenessOptions vendorOption;
                vendorOption.metadata_keys[CLIENT_PID_KEY] = std::to_string(callingPid);
                algoHandle_.pAlgorithm->OffCarAwareness(featureName, nullptr, vendorOption);
            }
        }
    }

    return RET_OK;
}
}  // namespace DeviceStatus
}  // namespace Msdp
}  // namespace OHOS