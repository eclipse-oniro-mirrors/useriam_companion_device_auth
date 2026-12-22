/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <memory>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "mock_guard.h"

#include "base_service_core.h"
#include "business_id_util.h"
#include "common_defines.h"
#include "service_common.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace CompanionDeviceAuth {
namespace {

constexpr TemplateId TEST_TEMPLATE_ID = 0x1234;

CompanionStatus MakeCompanionStatus(const std::vector<BusinessId> &peerSupportedBusinessIds)
{
    CompanionStatus companionStatus;
    companionStatus.templateId = TEST_TEMPLATE_ID;
    companionStatus.isValid = true;
    companionStatus.companionDeviceStatus.supportedBusinessIds = peerSupportedBusinessIds;
    return companionStatus;
}

class BaseServiceCoreTest : public testing::Test {
public:
    BaseServiceCoreTest() = default;
    ~BaseServiceCoreTest() override = default;

    void SetUp()
    {
    }
    void TearDown()
    {
    }
};

// A business id that the local host profile does not announce is rejected even when the peer
// announces it.
HWTEST_F(BaseServiceCoreTest, UpdateTemplateEnabledBusinessIds_RejectsValueOutsideHostList, TestSize.Level0)
{
    MockGuard guard;
    auto core = std::make_shared<BaseServiceCore>(nullptr, std::vector<BusinessId> { BusinessId::DEFAULT });

    auto companionStatus = MakeCompanionStatus({ BusinessId::DEFAULT, BusinessId::VENDOR_BEGIN });
    EXPECT_CALL(guard.GetCompanionManager(), GetCompanionStatus(_))
        .WillOnce(Return(std::make_optional(companionStatus)));
    EXPECT_CALL(guard.GetCompanionManager(), UpdateCompanionEnabledBusinessIds(_, _)).Times(0);

    ResultCode ret =
        core->UpdateTemplateEnabledBusinessIds(TEST_TEMPLATE_ID, { static_cast<int32_t>(BusinessId::VENDOR_BEGIN) });

    EXPECT_EQ(ret, ResultCode::INVALID_BUSINESS_ID);
}

// Same rule as enroll: a business id must also be announced by the peer companion, otherwise the
// update could enable a value enroll would have filtered.
HWTEST_F(BaseServiceCoreTest, UpdateTemplateEnabledBusinessIds_RejectsValueOutsidePeerSupport, TestSize.Level0)
{
    MockGuard guard;
    auto core = std::make_shared<BaseServiceCore>(nullptr,
        std::vector<BusinessId> { BusinessId::DEFAULT, BusinessId::VENDOR_BEGIN });

    auto companionStatus = MakeCompanionStatus({ BusinessId::DEFAULT });
    EXPECT_CALL(guard.GetCompanionManager(), GetCompanionStatus(_))
        .WillOnce(Return(std::make_optional(companionStatus)));
    EXPECT_CALL(guard.GetCompanionManager(), UpdateCompanionEnabledBusinessIds(_, _)).Times(0);

    ResultCode ret =
        core->UpdateTemplateEnabledBusinessIds(TEST_TEMPLATE_ID, { static_cast<int32_t>(BusinessId::VENDOR_BEGIN) });

    EXPECT_EQ(ret, ResultCode::INVALID_BUSINESS_ID);
}

HWTEST_F(BaseServiceCoreTest, UpdateTemplateEnabledBusinessIds_AcceptsValueInBothLists, TestSize.Level0)
{
    MockGuard guard;
    auto core = std::make_shared<BaseServiceCore>(nullptr,
        std::vector<BusinessId> { BusinessId::DEFAULT, BusinessId::VENDOR_BEGIN });

    auto companionStatus = MakeCompanionStatus({ BusinessId::DEFAULT, BusinessId::VENDOR_BEGIN });
    EXPECT_CALL(guard.GetCompanionManager(), GetCompanionStatus(_))
        .WillOnce(Return(std::make_optional(companionStatus)));
    std::vector<BusinessId> updatedIds;
    EXPECT_CALL(guard.GetCompanionManager(), UpdateCompanionEnabledBusinessIds(_, _))
        .WillOnce(DoAll(SaveArg<1>(&updatedIds), Return(ResultCode::SUCCESS)));

    ResultCode ret = core->UpdateTemplateEnabledBusinessIds(TEST_TEMPLATE_ID,
        { static_cast<int32_t>(BusinessId::DEFAULT), static_cast<int32_t>(BusinessId::VENDOR_BEGIN) });

    EXPECT_EQ(ret, ResultCode::SUCCESS);
    std::vector<BusinessId> expectedIds = { BusinessId::DEFAULT, BusinessId::VENDOR_BEGIN };
    EXPECT_EQ(updatedIds, expectedIds);
}

HWTEST_F(BaseServiceCoreTest, UpdateTemplateEnabledBusinessIds_UnknownTemplate, TestSize.Level0)
{
    MockGuard guard;
    auto core = std::make_shared<BaseServiceCore>(nullptr, std::vector<BusinessId> { BusinessId::DEFAULT });

    // MockGuard defaults GetCompanionStatus to nullopt: unknown template.
    EXPECT_CALL(guard.GetCompanionManager(), UpdateCompanionEnabledBusinessIds(_, _)).Times(0);

    ResultCode ret =
        core->UpdateTemplateEnabledBusinessIds(TEST_TEMPLATE_ID, { static_cast<int32_t>(BusinessId::DEFAULT) });

    EXPECT_EQ(ret, ResultCode::NOT_ENROLLED);
}

HWTEST_F(BaseServiceCoreTest, UpdateTemplateEnabledBusinessIds_OversizeRejected, TestSize.Level0)
{
    MockGuard guard;
    auto core = std::make_shared<BaseServiceCore>(nullptr, std::vector<BusinessId> { BusinessId::DEFAULT });

    std::vector<int32_t> oversize(static_cast<size_t>(MAX_ENABLED_BUSINESS_IDS) + 1,
        static_cast<int32_t>(BusinessId::DEFAULT));
    EXPECT_CALL(guard.GetCompanionManager(), GetCompanionStatus(_)).Times(0);
    EXPECT_CALL(guard.GetCompanionManager(), UpdateCompanionEnabledBusinessIds(_, _)).Times(0);

    ResultCode ret = core->UpdateTemplateEnabledBusinessIds(TEST_TEMPLATE_ID, oversize);

    EXPECT_EQ(ret, ResultCode::INVALID_PARAMETERS);
}
} // namespace
} // namespace CompanionDeviceAuth
} // namespace UserIam
} // namespace OHOS
